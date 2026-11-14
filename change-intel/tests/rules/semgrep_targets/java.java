package com.acme.web;

import java.io.*;
import java.net.URL;
import java.nio.file.Paths;
import java.sql.*;
import javax.servlet.http.HttpServletRequest;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {

    @GetMapping("/users")
    public String find(@RequestParam String name, Connection conn) throws Exception {
        Statement st = conn.createStatement();
        // ruleid: sg-java-sqli
        st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        // ok: sg-java-sqli
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, name);
        return "ok";
    }

    @GetMapping("/order")
    public String order(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id");
        // ruleid: sg-java-sqli
        conn.prepareStatement("SELECT * FROM orders WHERE id = " + id);
        int n = Integer.parseInt(request.getParameter("n"));
        // ok: sg-java-sqli
        conn.prepareStatement("SELECT * FROM orders LIMIT " + n);
        return "ok";
    }

    @PostMapping("/ping")
    public String ping(@RequestParam("host") String host) throws Exception {
        // ruleid: sg-java-command-injection
        Runtime.getRuntime().exec("ping -c 1 " + host);
        // ok: sg-java-command-injection
        Runtime.getRuntime().exec(new String[]{"uptime"});
        return "ok";
    }

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        // ruleid: sg-java-ssrf
        URL u = new URL(url);
        // ok: sg-java-ssrf
        URL fixed = new URL("https://api.example.com/health");
        return u.toString() + fixed;
    }

    @GetMapping("/file")
    public String file(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        // ruleid: sg-java-path-traversal
        File f = new File("/srv/files", name);
        // ok: sg-java-path-traversal
        File g = new File("/srv/files", FilenameUtils.getName(name));
        return f.getPath() + g.getPath();
    }

    @GetMapping("/calc")
    public Object calc(@RequestParam String expr) {
        // ruleid: sg-java-expression-injection
        return new SpelExpressionParser().parseExpression(expr).getValue();
    }

    @PostMapping("/import")
    public Object load(HttpServletRequest request) throws Exception {
        // ruleid: sg-java-unsafe-deserialization
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        return in.readObject();
    }

    public Object parse(InputStream xml) throws Exception {
        // ruleid: sg-java-xxe-documentbuilder
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        return dbf.newDocumentBuilder().parse(xml);
    }

    public Object parseSafe(InputStream xml) throws Exception {
        // ok: sg-java-xxe-documentbuilder
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(xml);
    }
}
