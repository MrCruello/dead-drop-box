package org.deaddrop.desktop;

import java.awt.GraphicsEnvironment;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.Console;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import org.deaddrop.core.DropBox;
import org.deaddrop.core.DropKey;
import org.deaddrop.core.Encryptor;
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
          encrypt KEYFILE FILE [OUT]   encrypt FILE for a drop box whose public key is in KEYFILE

        Settings: title bindAddress port publicUrl pathPrefix trustedProxies maxUploadMb maxDecryptedMb outputFolder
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
                case "encrypt" -> encrypt(rest);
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
            Runner.requestNewKeys(app.dataDir);
            System.err.println("The keys are replaced now, or when the server next starts.");
            return;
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
                + "maxUploadMb=%d%nmaxDecryptedMb=%d%noutputFolder=%s%naccess=%s%nautostart=%s%n",
            s.title, s.bindAddress, s.port, s.publicUrl, s.pathPrefix, s.trustedProxies, s.maxUploadMb,
            s.maxDecryptedMb, App.outputFolder(s), s.isRestricted() ? "login as " + s.username : "unrestricted",
            s.startMode.name().toLowerCase(Locale.ROOT));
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

    private static void encrypt(List<String> args) throws IOException {
        if (args.size() < 2 || args.size() > 3) {
            throw new IllegalArgumentException("encrypt needs a key file and a file");
        }
        Path file = Path.of(args.get(1));
        Path out = args.size() == 3 ? Path.of(args.get(2)) : Path.of(file + ".pgp");
        Encryptor.Recipient recipient = Encryptor.readKeys(Files.readString(Path.of(args.get(0)))).get(0);
        encrypt(file, out, recipient);
        System.err.println("Encrypted with " + recipient.description + ", key " + recipient.fingerprint + "\n" + out);
    }

    /** Never overwrites, and leaves nothing behind when it fails. */
    static void encrypt(Path file, Path out, Encryptor.Recipient recipient) throws IOException {
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file))) {
            try (OutputStream target = new BufferedOutputStream(
                Files.newOutputStream(out, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE))) {
                Encryptor.encrypt(in, file.getFileName().toString(), recipient, target);
            } catch (java.nio.file.FileAlreadyExistsException e) {
                throw new IOException(out + " already exists", e);
            } catch (IOException e) {
                Files.deleteIfExists(out);
                throw e;
            }
        }
    }
}
