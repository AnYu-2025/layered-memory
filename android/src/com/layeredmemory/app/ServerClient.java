// SPDX-License-Identifier: MIT
package com.layeredmemory.app;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.nio.charset.Charset;

/**
 * Minimal HttpURLConnection client for the loopback layered-memory-web server.
 * Missing Origin / Sec-Fetch-Site headers are accepted by the console.
 */
public final class ServerClient {
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final int TIMEOUT_MS = 8000;

    public static final class Response {
        public final int status;
        public final String body;
        public final JSONObject json;

        Response(int status, String body, JSONObject json) {
            this.status = status;
            this.body = body;
            this.json = json;
        }

        public boolean ok() {
            return status >= 200 && status < 300 && json != null && json.optBoolean("ok", false);
        }
    }

    private final String baseUrl;
    private final String token;

    public ServerClient(String baseUrl, String token) {
        this.baseUrl = trimSlash(baseUrl);
        this.token = token == null ? "" : token.trim();
    }

    public static boolean isAllowedDevUrl(String raw) {
        try {
            URI uri = URI.create(raw.trim());
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null) {
                return false;
            }
            if ("https".equalsIgnoreCase(scheme)) {
                return true;
            }
            if (!"http".equalsIgnoreCase(scheme)) {
                return false;
            }
            return isLocalDevHost(host);
        } catch (Exception exc) {
            return false;
        }
    }

    public static boolean isLocalDevHost(String host) {
        String h = host.trim().toLowerCase();
        if ("localhost".equals(h) || "127.0.0.1".equals(h) || "::1".equals(h)) {
            return true;
        }
        if ("10.0.2.2".equals(h) || "10.0.3.2".equals(h)) {
            return true;
        }
        try {
            InetAddress addr = InetAddress.getByName(h);
            return addr.isLoopbackAddress() || addr.isSiteLocalAddress();
        } catch (Exception exc) {
            return false;
        }
    }

    public Response get(String path) throws Exception {
        return request("GET", path, null);
    }

    public Response post(String path, JSONObject payload) throws Exception {
        return request("POST", path, payload == null ? new JSONObject() : payload);
    }

    private Response request(String method, String path, JSONObject payload) throws Exception {
        URL url = new URL(baseUrl + path);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setConnectTimeout(TIMEOUT_MS);
        conn.setReadTimeout(TIMEOUT_MS);
        conn.setRequestMethod(method);
        conn.setRequestProperty("Accept", "application/json");
        if (!token.isEmpty()) {
            conn.setRequestProperty("X-LM-Operator-Token", token);
        }
        if (payload != null) {
            byte[] body = payload.toString().getBytes(UTF8);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("Content-Length", String.valueOf(body.length));
            OutputStream out = conn.getOutputStream();
            try {
                out.write(body);
            } finally {
                out.close();
            }
        }
        int status = conn.getResponseCode();
        InputStream stream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
        String text = readFully(stream);
        JSONObject json = null;
        try {
            if (text != null && text.length() > 0) {
                json = new JSONObject(text);
            }
        } catch (Exception ignored) {
            json = null;
        }
        conn.disconnect();
        return new Response(status, text, json);
    }

    private static String readFully(InputStream stream) throws Exception {
        if (stream == null) {
            return "";
        }
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] chunk = new byte[4096];
        int n;
        try {
            while ((n = stream.read(chunk)) >= 0) {
                buf.write(chunk, 0, n);
            }
        } finally {
            stream.close();
        }
        return new String(buf.toByteArray(), UTF8);
    }

    private static String trimSlash(String url) {
        String value = url == null ? "" : url.trim();
        while (value.endsWith("/")) {
            value = value.substring(0, value.length() - 1);
        }
        return value;
    }
}
