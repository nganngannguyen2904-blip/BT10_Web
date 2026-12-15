package vn.iotstar;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;

import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.util.Locale;

@SpringBootApplication
public class JwtSpringboot3Application {

    private static final Logger log = LoggerFactory.getLogger(JwtSpringboot3Application.class);

    @Value("${server.port:8005}")
    private int serverPort;

    @Value("${app.open-browser:true}")
    private boolean openBrowser;

    public static void main(String[] args) {
        SpringApplication.run(JwtSpringboot3Application.class, args);
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        String loginUrl = "http://localhost:" + serverPort + "/login";
        String h2Url = "http://localhost:" + serverPort + "/h2-console";

        log.info("==============================================================");
        log.info("Web UI (Login / Register): {}", loginUrl);
        log.info("H2 Database Console      : {}", h2Url);
        log.info("==============================================================");

        if (!openBrowser) {
            return;
        }

        launchBrowser(loginUrl);
    }

    private void launchBrowser(String url) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.contains("win")) {
                new ProcessBuilder("cmd", "/c", "start", "", url).start();
            } else if (os.contains("mac")) {
                new ProcessBuilder("open", url).start();
            } else if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(url));
            } else {
                new ProcessBuilder("xdg-open", url).start();
            }
        } catch (IOException | UnsupportedOperationException e) {
            log.warn("Could not open browser automatically. Please open manually: {}", url, e);
        }
    }
}
