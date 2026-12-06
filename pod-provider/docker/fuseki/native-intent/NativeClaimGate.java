package org.activitypods.paper.storage;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Base64;
import java.util.Enumeration;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import org.apache.shiro.SecurityUtils;

/** Disposable native gate only. No receipt, SQL admission or completion. */
public final class NativeClaimGate {
    private static final Path ROOT = Path.of("/fuseki");
    private static final Path JOURNAL = ROOT.resolve("native-intent");
    private static final String MODE = "hosted-native-claim-candidate";
    private static final int MAX_BODY = 16384;
    private final NativeCreationIntent journal;

    private NativeClaimGate() throws IOException {
        try {
            if (!MODE.equals(System.getenv("PAPER_NATIVE_GATE_MODE"))) throw refused();
            byte[] issuer = decode("PAPER_NATIVE_ISSUER_SPKI_B64", 128);
            byte[] template = decode("PAPER_NATIVE_TEMPLATE_B64", MAX_BODY);
            journal = new NativeCreationIntent(JOURNAL, env("PAPER_NATIVE_PROVIDER_ORIGIN"),
                env("PAPER_NATIVE_STORAGE_SERVICE_ID"), env("PAPER_FUSEKI_GENERATION_ID"),
                issuer, env("PAPER_NATIVE_ISSUER_SHA256"), template, env("PAPER_NATIVE_TEMPLATE_SHA256"));
        } catch (Exception ex) { throw refused(); }
    }
    private static IOException refused() { return new IOException("Native dataset request refused"); }
    private static String env(String name) throws IOException {
        String value = System.getenv(name);
        if (value == null || value.isEmpty()) throw refused();
        return value;
    }
    private static byte[] decode(String name, int max) throws IOException {
        String value = env(name);
        if (value.length() > ((max + 2) / 3) * 4) throw refused();
        byte[] raw = Base64.getDecoder().decode(value);
        if (raw.length < 1 || raw.length > max || !Base64.getEncoder().encodeToString(raw).equals(value))
            throw refused();
        return raw;
    }
    private static final class Holder {
        private static final NativeClaimGate INSTANCE = init();
        private static NativeClaimGate init() {
            try { return new NativeClaimGate(); }
            catch (IOException ex) { throw new IllegalStateException("Native gate configuration refused"); }
        }
    }
    public static NativeClaimGate instance() { return Holder.INSTANCE; }

    public static void syncDirectory(Path dir) throws IOException {
        if (!dir.toRealPath().equals(dir) || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) throw refused();
        try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            ch.force(true);
        }
    }
    private static void exclusiveFile(Path path, byte[] bytes) throws IOException {
        try (FileChannel ch = FileChannel.open(path,
             Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
             PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
            ByteBuffer b = ByteBuffer.wrap(bytes);
            while (b.hasRemaining()) if (ch.write(b) <= 0) throw refused();
            ch.force(true);
        }
        syncDirectory(path.getParent());
    }

    /** Called by the dedicated launcher before starting Jena; never repair a partial journal. */
    public static void main(String[] args) {
        try {
            if (args.length != 1 || !MODE.equals(env("PAPER_NATIVE_GATE_MODE"))) throw refused();
            if (args[0].equals("fresh")) {
                if (!ROOT.toRealPath().equals(ROOT)) throw refused();
                String service = env("PAPER_NATIVE_STORAGE_SERVICE_ID");
                String generation = env("PAPER_FUSEKI_GENERATION_ID");
                String uuid = "[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}";
                if (!service.matches(uuid) || !generation.matches(uuid) || service.equals(generation)) throw refused();
                Files.createDirectory(JOURNAL, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
                exclusiveFile(JOURNAL.resolve("generation"), (service+"\n"+generation+"\n").getBytes(StandardCharsets.UTF_8));
                syncDirectory(ROOT);
            } else if (!args[0].equals("existing")) throw refused();
            instance();
        } catch (Exception | LinkageError ex) {
            System.err.println("Native gate bootstrap refused");
            System.exit(64);
        }
    }

    private static String single(HttpServletRequest req, String name, boolean required) throws IOException {
        Enumeration<String> values = req.getHeaders(name);
        if (values == null || !values.hasMoreElements()) {
            if (required) throw refused();
            return null;
        }
        String result = values.nextElement();
        if (values.hasMoreElements() || result == null || result.isEmpty() || result.indexOf(',') >= 0)
            throw refused();
        return result;
    }
    public static void assertProvisioner(HttpServletRequest req) throws IOException {
        try {
            var subject = SecurityUtils.getSubject();
            if (!req.isSecure() || !subject.isAuthenticated() ||
                !"hosted-provisioner".equals(subject.getPrincipal())) throw refused();
        } catch (Exception ex) { throw refused(); }
    }
    public static void assertLive(NativeCreationIntent.Intent intent) throws IOException {
        if (System.currentTimeMillis() >= intent.expiresAtMs()) throw refused();
    }

    public record Prepared(NativeCreationIntent.Intent intent, byte[] assembler) {}
    public Prepared admit(HttpServletRequest req) throws IOException {
        assertProvisioner(req);
        if (!"POST".equals(req.getMethod()) || !"/$/datasets".equals(req.getRequestURI()) ||
            req.getQueryString() != null || !"text/turtle".equals(single(req,"Content-Type",true)) ||
            single(req,"Transfer-Encoding",false) != null) throw refused();
        String encoding = single(req,"Content-Encoding",false);
        if (encoding != null && !encoding.equals("identity")) throw refused();
        String length = single(req,"Content-Length",true);
        if (!length.matches("[1-9][0-9]{0,4}")) throw refused();
        int n = Integer.parseInt(length);
        if (n > MAX_BODY || req.getContentLengthLong() != n) throw refused();
        String payload = single(req,"X-Paper-Claim-Payload",true);
        String signature = single(req,"X-Paper-Claim-Signature",true);
        if (payload.length() > 2731 || signature.length() != 86) throw refused();
        byte[] bytes = req.getInputStream().readNBytes(n+1);
        if (bytes.length != n) throw refused();
        var intent = journal.admitCanonical(payload,signature,bytes);
        assertLive(intent);
        return new Prepared(intent,bytes);
    }

    /** No overwrite; staging file outside Jena configuration scan. Not a commit receipt. */
    public static void publishConfiguration(NativeCreationIntent.Intent intent, Path target, byte[] bytes) throws IOException {
        assertLive(intent);
        if (!target.equals(ROOT.resolve("configuration").resolve(intent.dataset()+".ttl")) ||
            bytes.length < 1 || bytes.length > 65536 ||
            !target.getParent().toRealPath().equals(target.getParent()) ||
            !Files.notExists(target,LinkOption.NOFOLLOW_LINKS)) throw refused();
        Path staged = JOURNAL.resolve("configuration-"+intent.reservationId());
        exclusiveFile(staged,bytes);
        assertLive(intent);
        Files.createLink(target,staged);
        syncDirectory(target.getParent());
        assertLive(intent);
    }
}
