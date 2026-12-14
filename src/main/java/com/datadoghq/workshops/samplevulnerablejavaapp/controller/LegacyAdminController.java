package com.datadoghq.workshops.samplevulnerablejavaapp.controller;

// INTENTIONALLY VULNERABLE TEST FILE.
// Used to compare SAST tools and to exercise the security triage gate.
// Do not copy any of this code into a real application.

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Base64;
import java.util.Random;

@RestController
public class LegacyAdminController {

    private static final Logger log = LoggerFactory.getLogger(LegacyAdminController.class);

    // V09 CWE-798: hard-coded credentials
    private static final String DB_URL = "jdbc:mysql://db.internal:3306/admin";
    private static final String DB_USER = "admin";
    private static final String DB_PASSWORD = "Sup3rS3cretAdm1nP@ss!";

    // V11 CWE-327: hard-coded key for a broken cipher
    private static final byte[] DES_KEY = "8bytekey".getBytes(StandardCharsets.UTF_8);

    // V01 CWE-89: SQL injection
    @GetMapping("/admin/users")
    public String findUser(@RequestParam String name) throws Exception {
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             Statement stmt = conn.createStatement()) {
            ResultSet rs = stmt.executeQuery("SELECT id, email FROM users WHERE name = '" + name + "'");
            StringBuilder out = new StringBuilder();
            while (rs.next()) {
                out.append(rs.getString("email")).append('\n');
            }
            return out.toString();
        }
    }

    // V02 CWE-78: OS command injection
    @GetMapping("/admin/ping")
    public String ping(@RequestParam String host) throws Exception {
        Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", "ping -c 1 " + host});
        return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    // V03 CWE-22: path traversal
    @GetMapping("/admin/logs")
    public String readLog(@RequestParam String file) throws Exception {
        return Files.readString(Paths.get("/var/log/app/" + file));
    }

    // V04 CWE-918: server-side request forgery
    @GetMapping("/admin/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        try (InputStream in = new URL(url).openStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // V05 CWE-611: XML external entity (XXE)
    @PostMapping("/admin/import")
    public String importXml(@RequestBody String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = dbf.newDocumentBuilder();
        Document doc = builder.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        return doc.getDocumentElement().getTextContent();
    }

    // V06 CWE-502: insecure deserialization
    @PostMapping("/admin/session")
    public String restoreSession(@RequestBody String payload) throws Exception {
        byte[] data = Base64.getDecoder().decode(payload);
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data))) {
            Object session = ois.readObject();
            return "restored " + session;
        }
    }

    // V07 CWE-79: reflected cross-site scripting
    @GetMapping("/admin/greet")
    public void greet(@RequestParam String user, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        response.getWriter().write("<h1>Welcome back, " + user + "</h1>");
    }

    // V08 CWE-601: open redirect
    @GetMapping("/admin/continue")
    public void continueTo(@RequestParam String next, HttpServletResponse response) throws Exception {
        response.sendRedirect(next);
    }

    // V10 CWE-328: weak hash for passwords
    public static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(digest);
    }

    // V11 CWE-327: DES in ECB mode
    public static String encrypt(String plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(DES_KEY, "DES"));
        return Base64.getEncoder().encodeToString(cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8)));
    }

    // V12 CWE-330: predictable random for a security token
    // V14 CWE-614 / CWE-1004: cookie without Secure and HttpOnly
    // V15 CWE-532: secret written to logs
    @PostMapping("/admin/login")
    public String login(@RequestParam String username, @RequestParam String password,
                        HttpServletResponse response) {
        log.info("Login attempt user={} password={}", username, password);
        String token = Long.toHexString(new Random().nextLong());
        Cookie cookie = new Cookie("ADMIN_SESSION", token);
        cookie.setSecure(false);
        cookie.setHttpOnly(false);
        response.addCookie(cookie);
        return token;
    }

    // V13 CWE-295: TLS certificate and hostname validation disabled
    public static void trustAllCertificates() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                public void checkClientTrusted(X509Certificate[] certs, String authType) { }
                public void checkServerTrusted(X509Certificate[] certs, String authType) { }
            }
        };
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, trustAll, new java.security.SecureRandom());
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
        HostnameVerifier allowAll = (hostname, session) -> true;
        HttpsURLConnection.setDefaultHostnameVerifier(allowAll);
    }
}
