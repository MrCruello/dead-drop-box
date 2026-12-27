package org.deaddrop.desktop;

import java.io.File;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.deaddrop.core.StartMode;

/** Registers the background server with the operating system, and starts it right away. */
final class Autostart {
    private static final String RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    private static final String NAME = "DeadDrop";

    private Autostart() {
    }

    static List<StartMode> supported() {
        return App.isMac() ? List.of(StartMode.OFF, StartMode.LOGIN)
            : List.of(StartMode.OFF, StartMode.LOGIN, StartMode.BOOT);
    }

    /** The command that runs the server without a window. */
    static List<String> serverCommand() throws IOException {
        Path jar;
        try {
            jar = Path.of(Autostart.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (URISyntaxException e) {
            throw new IOException(e);
        }
        if (!Files.isRegularFile(jar)) {
            throw new IOException("Automatic start needs the packaged application, not a development build");
        }
        Path java = Path.of(System.getProperty("java.home"), "bin", App.isWindows() ? "javaw.exe" : "java");
        return List.of(java.toString(), "-jar", jar.toString(), "serve");
    }

    /** Switches from one mode to another. The caller has already stopped any running server. */
    static void change(StartMode from, StartMode to) throws IOException, InterruptedException {
        if (!supported().contains(to)) {
            throw new IOException("Start at boot is not available on this system");
        }
        if (App.isWindows()) {
            windows(from, to);
        } else if (App.isMac()) {
            mac(to);
        } else {
            linux(from, to);
        }
    }

    // ---- Linux: a systemd user service; "lingering" lets it run before anyone logs in.

    static String systemdUnit(List<String> command) {
        StringBuilder exec = new StringBuilder();
        for (String part : command) {
            exec.append(exec.length() == 0 ? "" : " ").append('"')
                .append(part.replace("\\", "\\\\").replace("\"", "\\\"").replace("%", "%%").replace("$", "$$"))
                .append('"');
        }
        return "[Unit]\nDescription=Dead drop box\n\n[Service]\nExecStart=" + exec
            + "\nRestart=on-failure\nRestartSec=10\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n";
    }

    private static void linux(StartMode from, StartMode to) throws IOException, InterruptedException {
        Path unit = Path.of(System.getProperty("user.home"), ".config/systemd/user/deaddrop.service");
        if (to == StartMode.OFF) {
            if (Files.exists(unit)) {
                run("systemctl", "--user", "disable", "--now", "deaddrop.service");
                Files.delete(unit);
                run("systemctl", "--user", "daemon-reload");
            }
        } else {
            Files.createDirectories(unit.getParent());
            Files.write(unit, systemdUnit(serverCommand()).getBytes(StandardCharsets.UTF_8));
            run("systemctl", "--user", "daemon-reload");
            run("systemctl", "--user", "enable", "deaddrop.service");
            run("systemctl", "--user", "restart", "deaddrop.service");
        }
        if (to == StartMode.BOOT) {
            run("loginctl", "enable-linger", System.getProperty("user.name"));
        } else if (from == StartMode.BOOT) {
            run("loginctl", "disable-linger", System.getProperty("user.name"));
        }
    }

    // ---- macOS: a LaunchAgent.

    static String launchAgent(List<String> command) {
        StringBuilder args = new StringBuilder();
        for (String part : command) {
            args.append("<string>").append(xml(part)).append("</string>");
        }
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\""
            + " \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key>"
            + "<string>org.deaddrop</string><key>ProgramArguments</key><array>" + args + "</array><key>RunAtLoad</key>"
            + "<true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict></dict></plist>\n";
    }

    private static void mac(StartMode to) throws IOException, InterruptedException {
        Path agent = Path.of(System.getProperty("user.home"), "Library/LaunchAgents/org.deaddrop.plist");
        if (Files.exists(agent)) {
            run("launchctl", "unload", "-w", agent.toString());
            Files.delete(agent);
        }
        if (to != StartMode.OFF) {
            Files.createDirectories(agent.getParent());
            Files.write(agent, launchAgent(serverCommand()).getBytes(StandardCharsets.UTF_8));
            run("launchctl", "load", "-w", agent.toString());
        }
    }

    // ---- Windows: the account's Run entry at login, or a scheduled task at boot.

    /** S4U runs the task as this user without a login and without storing a password. No network drives, though. */
    static String windowsTask(String user, List<String> command) {
        StringBuilder args = new StringBuilder();
        for (String part : command.subList(1, command.size())) {
            args.append(args.length() == 0 ? "" : " ").append(quote(part));
        }
        return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
            + "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
            + "<RegistrationInfo><Description>Dead drop box server</Description></RegistrationInfo>"
            + "<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>"
            + "<Principals><Principal id=\"Author\"><UserId>" + xml(user) + "</UserId><LogonType>S4U</LogonType>"
            + "<RunLevel>LeastPrivilege</RunLevel></Principal></Principals>"
            + "<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
            + "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
            + "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
            + "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"
            + "<RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure></Settings>"
            + "<Actions Context=\"Author\"><Exec><Command>" + xml(command.get(0)) + "</Command><Arguments>"
            + xml(args.toString()) + "</Arguments></Exec></Actions></Task>";
    }

    private static void windows(StartMode from, StartMode to) throws IOException, InterruptedException {
        String user = windowsUser();
        // One task per account, since task names are shared by the whole computer.
        String task = NAME + "-" + user.replaceAll("[^A-Za-z0-9]", "_");
        if (from == StartMode.BOOT && to != StartMode.BOOT) {
            elevated("schtasks.exe /Delete /F /TN '" + task + "'; exit $LASTEXITCODE");
        }
        if (from == StartMode.LOGIN && to != StartMode.LOGIN) {
            run("reg", "delete", RUN_KEY, "/v", NAME, "/f");
        }
        if (to == StartMode.LOGIN) {
            List<String> command = serverCommand();
            StringBuilder line = new StringBuilder();
            for (String part : command) {
                line.append(line.length() == 0 ? "" : " ").append(quote(part));
            }
            // PowerShell avoids reg.exe's own quoting rules for the embedded quotes. SetValue creates a missing key.
            powershell("[Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
                + "CurrentVersion\\Run', '" + NAME + "', " + psQuote(line.toString()) + ")");
            new ProcessBuilder(command).start();
        }
        if (to == StartMode.BOOT) {
            Path xml = Files.createTempFile("deaddrop", ".xml");
            try {
                Files.write(xml, ("\uFEFF" + windowsTask(user, serverCommand())).getBytes(StandardCharsets.UTF_16LE));
                elevated("schtasks.exe /Create /F /TN '" + task + "' /XML " + psQuote(xml.toString())
                    + "; if ($LASTEXITCODE -eq 0) { schtasks.exe /Run /TN '" + task + "' }; exit $LASTEXITCODE");
            } finally {
                Files.deleteIfExists(xml);
            }
        }
    }

    private static String windowsUser() {
        String domain = System.getenv("USERDOMAIN");
        return (domain == null ? "" : domain + "\\") + System.getProperty("user.name");
    }

    /** Runs a script after one administrator prompt. */
    private static void elevated(String script) throws IOException, InterruptedException {
        powershell("$i = [System.Diagnostics.ProcessStartInfo]::new('powershell.exe',"
            + " '-NoProfile -NonInteractive -EncodedCommand " + encode(script) + "');"
            + " $i.UseShellExecute = $true; $i.Verb = 'runas'; $i.WindowStyle = 'Hidden';"
            + " $p = [System.Diagnostics.Process]::Start($i); $p.WaitForExit(); exit $p.ExitCode");
    }

    /** Scripts use .NET only: cmdlet modules fail to load when the app was started from a newer PowerShell. */
    private static void powershell(String script) throws IOException, InterruptedException {
        run("powershell.exe", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-EncodedCommand",
            encode("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " + script));
    }

    static String encode(String script) {
        return Base64.getEncoder().encodeToString(script.getBytes(StandardCharsets.UTF_16LE));
    }

    static String psQuote(String text) {
        return "'" + text.replace("'", "''").replace("\u2018", "\u2018\u2018").replace("\u2019", "\u2019\u2019") + "'";
    }

    private static String quote(String part) {
        return part.indexOf(' ') < 0 ? part : "\"" + part + "\"";
    }

    private static String xml(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static void run(String... command) throws IOException, InterruptedException {
        File output = File.createTempFile("deaddrop", ".out");
        try {
            Process process = new ProcessBuilder(new ArrayList<>(List.of(command))).redirectErrorStream(true)
                .redirectOutput(output).start();
            process.getOutputStream().close();
            // Long enough for someone to answer the administrator prompt.
            if (!process.waitFor(3, TimeUnit.MINUTES)) {
                process.destroy();
                throw new IOException(command[0] + " did not finish");
            }
            if (process.exitValue() != 0) {
                String text = Files.readString(output.toPath(), StandardCharsets.ISO_8859_1).trim();
                throw new IOException(command[0] + " failed (" + process.exitValue() + "): "
                    + text.substring(0, Math.min(2000, text.length())));
            }
        } finally {
            Files.deleteIfExists(output.toPath());
        }
    }
}
