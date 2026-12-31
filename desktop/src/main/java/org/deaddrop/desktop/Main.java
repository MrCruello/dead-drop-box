package org.deaddrop.desktop;

import java.awt.GraphicsEnvironment;
import java.io.Console;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.deaddrop.core.ApprovedSenders;
import org.deaddrop.core.DropBox;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.PendingKeys;
import org.deaddrop.core.Runner;
import org.deaddrop.core.Settings;
import org.deaddrop.core.StartMode;

/** Entry point: the window when started without arguments, otherwise one of the commands below. */
public final class Main {
    private static final String HELP = """
        Dead drop box

          (no command)                 open the window
          serve                        run the server until stopped
          stop                         stop the running server
          autostart off|login|boot     start the server automatically
          keys [new]                   print the public keys, or replace all keys
          config                       show the settings
          config NAME=VALUE ...        change settings, for example: config port=9000 bindAddress=0.0.0.0
          login USERNAME               require this username and a password (asked for, or read from input)
          login off                    allow access without a password
          senders                      list the approved senders
          senders add KEYFILE [NAME]   approve the owner of a public key; NAME is also the name of their folder
          senders remove FINGERPRINT   remove an approved sender
          senders waiting              list the public keys that visitors submitted
          senders approve FINGERPRINT [NAME]
                                       approve a submitted key after comparing its fingerprint with the sender
          senders reject FINGERPRINT   delete a submitted key
          encrypt [--send] [--sign PRIVATEKEY] KEYFILE FILE [OUT]
                                       encrypt FILE for a drop box whose public key is in KEYFILE, and send it there

        Settings: title bindAddress port publicUrl pathPrefix trustedProxies maxUploadMb maxDecryptedMb outputFolder
                  offerApps offerP521 (offer key 4 for GnuPG, which is not post-quantum)
                  requireSignature (accept only files signed by an approved sender)
                  acceptKeys (let visitors submit their public key for approval)
        """;

    private Main() {
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        try {
            String command = args.length == 0 ? "gui" : args[0].toLowerCase(Locale.ROOT);
            List<String> rest = Arrays.asList(args).subList(Math.min(1, args.length), args.length);
            switch (command) {
                case "gui" -> {
                    if (GraphicsEnvironment.isHeadless()) {
                        System.err.println("No display available.\n" + HELP);
                        return 2;
                    }
                    MainWindow.open(new App());
                    Thread.currentThread().join();
                }
                case "serve" -> {
                    return serve(new App());
                }
                case "stop" -> {
                    if (!Runner.requestStop(new App().dataDir, 20_000)) {
                        throw new IOException("The server did not stop in time");
                    }
                }
                case "autostart" -> autostart(new App(), StartMode.valueOf(one(rest).toUpperCase(Locale.ROOT)));
                case "keys" -> keys(new App(), rest);
                case "config" -> config(new App(), rest);
                case "login" -> login(new App(), one(rest));
                case "senders" -> senders(new App(), rest);
                case "encrypt" -> org.deaddrop.encrypt.Main.encrypt(rest);
                case "help", "-h", "--help" -> System.out.println(HELP);
                default -> throw new IllegalArgumentException("Unknown command: " + command);
            }
            return 0;
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage() + "\n\n" + HELP);
            return 2;
        } catch (IOException e) {
            System.err.println("Error: " + e.getMessage());
            return 1;
        } catch (InterruptedException e) {
            return 1;
        }
    }

    private static String one(List<String> args) {
        if (args.size() != 1) {
            throw new IllegalArgumentException("Expected exactly one argument");
        }
        return args.get(0);
    }

    private static int serve(App app) throws IOException, InterruptedException {
        if (DropBox.isRunningElsewhere(app.dataDir)) {
            throw new IOException("The drop box is already running");
        }
        Runner runner = app.runner(true);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                runner.stop();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }));
        runner.start();
        runner.join();
        return runner.problem().isEmpty() ? 0 : 1;
    }

    static void autostart(App app, StartMode mode) throws IOException, InterruptedException {
        if (!Runner.requestStop(app.dataDir, 20_000)) {
            throw new IOException("The running server did not stop in time");
        }
        Settings settings = app.settings();
        Autostart.change(settings.startMode, mode);
        settings.startMode = mode;
        app.save(settings);
    }

    private static void keys(App app, List<String> args) throws IOException {
        if (args.equals(List.of("new"))) {
            String name = app.settings().keyName();
            Runner.requestNewKeys(app.dataDir);
            System.err.println("Name of the new keys: " + name);
            System.err.println("The keys are replaced now, or when the server next starts.");
            return;
        }
        if (Runner.isNewKeysRequested(app.dataDir)) {
            System.err.println("Do not share these keys: they are replaced when the server next starts.");
        }
        for (DropKey key : app.keys()) {
            System.err.println(key.kind.id + ". " + key.kind.algorithms + "\n   " + key.fingerprint);
            System.out.print(key.armoredPublicKey);
        }
    }

    private static void config(App app, List<String> changes) throws IOException {
        Settings s = app.settings();
        for (String change : changes) {
            int equals = change.indexOf('=');
            String name = equals < 0 ? change : change.substring(0, equals);
            String value = change.substring(equals + 1);
            switch (equals < 0 ? "" : name) {
                case "title" -> s.title = value;
                case "bindAddress" -> s.bindAddress = value;
                case "port" -> s.port = Integer.parseInt(value);
                case "publicUrl" -> s.publicUrl = value;
                case "pathPrefix" -> s.pathPrefix = value;
                case "trustedProxies" -> s.trustedProxies = value;
                case "offerApps" -> s.offerApps = isTrue(name, value);
                case "offerP521" -> s.offerP521 = isTrue(name, value);
                case "acceptKeys" -> s.acceptKeys = isTrue(name, value);
                case "requireSignature" -> {
                    if (isTrue(name, value) && !s.requireSignature) {
                        app.senders().checkNotEmpty();
                    }
                    s.requireSignature = isTrue(name, value);
                }
                case "maxUploadMb" -> s.maxUploadMb = Integer.parseInt(value);
                case "maxDecryptedMb" -> s.maxDecryptedMb = Integer.parseInt(value);
                case "outputFolder" -> s.outputFolder = value.isEmpty() ? "" : Path.of(value).toAbsolutePath().toString();
                default -> throw new IllegalArgumentException("Unknown setting: " + change);
            }
        }
        if (!changes.isEmpty()) {
            app.save(s);
        }
        System.out.printf("title=%s%nbindAddress=%s%nport=%d%npublicUrl=%s%npathPrefix=%s%ntrustedProxies=%s%n"
                + "offerApps=%s%nofferP521=%s%nrequireSignature=%s%nacceptKeys=%s%nmaxUploadMb=%d%nmaxDecryptedMb=%d%noutputFolder=%s%naccess=%s%nautostart=%s%n",
            s.title, s.bindAddress, s.port, s.publicUrl, s.pathPrefix, s.trustedProxies, s.offerApps,
            s.offerP521, s.requireSignature, s.acceptKeys, s.maxUploadMb,
            s.maxDecryptedMb, App.outputFolder(s), s.isRestricted() ? "login as " + s.username : "unrestricted",
            s.startMode.name().toLowerCase(Locale.ROOT));
    }

    private static boolean isTrue(String name, String value) {
        if (!value.equals("true") && !value.equals("false")) {
            throw new IllegalArgumentException(name + " must be true or false");
        }
        return value.equals("true");
    }

    private static void senders(App app, List<String> args) throws IOException {
        ApprovedSenders senders = app.senders();
        if (args.isEmpty()) {
            for (ApprovedSenders.Sender sender : senders.list()) {
                show(sender);
            }
        } else if (args.get(0).equals("add") && (args.size() == 2 || args.size() == 3)) {
            Path file = Path.of(args.get(1));
            if (!Files.isRegularFile(file) || Files.size(file) > ApprovedSenders.MAX_KEY_BYTES) {
                throw new IOException("Not a public key file: " + file);
            }
            ApprovedSenders.Sender key = ApprovedSenders.read(Files.readAllBytes(file));
            show(senders.approve(key, args.size() == 3 ? args.get(2) : key.name));
            System.err.println("Approved. Compare this fingerprint with the sender through another channel.");
        } else if (args.get(0).equals("remove") && args.size() == 2) {
            if (!senders.remove(args.get(1))) {
                throw new IOException("There is no sender with this fingerprint");
            }
        } else if (args.get(0).equals("waiting") && args.size() == 1) {
            for (PendingKeys.Waiting waiting : app.waiting()) {
                System.out.println(waiting.fileName);
                System.out.println(waiting.key == null ? "   " + waiting.problem : "   calls itself " + waiting.key.name
                    + "\n   " + (waiting.problem.isEmpty() ? waiting.key.description() : waiting.problem)
                    + "\n   " + waiting.key.fingerprint);
            }
            return;
        } else if (args.get(0).equals("approve") && (args.size() == 2 || args.size() == 3)) {
            ApprovedSenders.Sender key = submitted(app, args.get(1));
            show(senders.approve(key, args.size() == 3 ? args.get(2) : key.name));
            app.pending().delete(key.fingerprint);
        } else if (args.get(0).equals("reject") && args.size() == 2) {
            app.pending().delete(submitted(app, args.get(1)).fingerprint);
            return;
        } else {
            throw new IllegalArgumentException("Unknown use of senders");
        }
        if (app.settings().requireSignature) {
            if (senders.list().isEmpty()) {
                System.err.println("Nobody is approved now, so every file is rejected.");
            }
        } else if (!args.isEmpty()) {
            System.err.println("Files are still accepted from everyone. To change that: config requireSignature=true");
        }
    }

    private static ApprovedSenders.Sender submitted(App app, String fingerprint) throws IOException {
        for (PendingKeys.Waiting waiting : app.waiting()) {
            if (waiting.key != null && waiting.key.hasFingerprint(fingerprint)) {
                return waiting.key;
            }
        }
        throw new IOException("No submitted key has this fingerprint");
    }

    private static void show(ApprovedSenders.Sender sender) {
        System.out.println(sender.name + "\n   " + sender.description() + "\n   " + sender.fingerprint);
    }

    private static void login(App app, String user) throws IOException {
        Settings settings = app.settings();
        if (user.equals("off")) {
            settings.setLogin("", new char[0]);
        } else {
            Console console = System.console();
            char[] password = console != null ? console.readPassword("Password for %s: ", user)
                : new String(System.in.readAllBytes(), StandardCharsets.UTF_8).replaceAll("[\r\n]+$", "").toCharArray();
            settings.setLogin(user, password == null ? new char[0] : password);
        }
        app.save(settings);
    }

}
