package org.activitypods.paper.storage;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Nonactivated Linux storage-side one-shot intent primitive. No Fuseki
 * servlet, dataset mutation, recovery adoption or completion authority.
 * Requires an independently initialized owner-private journal and a trusted
 * storage process/filesystem namespace (no same-UID or root adversary).
 * Never clean up an uncertain slot or retry a write after an IO failure.
 */
public final class NativeCreationIntent {
    private static final Pattern UUID = Pattern.compile("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}");
    private static final Pattern DATASET = Pattern.compile("claimtest-[a-z0-9]{8,24}");
    private static final Pattern ORIGIN = Pattern.compile("https://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.up\\.railway\\.app");
    private static final Pattern HEX = Pattern.compile("[a-f0-9]{64}");
    private static final long MAX_SAFE = 9007199254740991L;
    private static final byte[] DOMAIN = utf8("activitypods:dataset-admin:claim:v1\0");
    private static final Set<java.nio.file.attribute.PosixFilePermission> PRIVATE_DIR =
        PosixFilePermissions.fromString("rwx------");
    private static final Set<java.nio.file.attribute.PosixFilePermission> PRIVATE_FILE =
        PosixFilePermissions.fromString("rw-------");

    private final Path root;
    private final Object rootKey;
    private final java.nio.file.attribute.UserPrincipal owner;
    private final String origin, service, generation, template;
    private final PublicKey issuer;

    public record Claim(String dataset, String ownerWebid, String reservationId, String nonce,
                        long issuedAtMs, long expiresAtMs, String signature) {}
    public record Intent(String dataset, String reservationId, String ticketSha256,
                         String assemblerSha256, String storageServiceId, String storageGenerationId,
                         long issuedAtMs, long expiresAtMs) {}

    public NativeCreationIntent(Path journal, String origin, String service, String generation,
                                byte[] issuerSpki, String issuerPin, byte[] templateBytes,
                                String templatePin) throws IOException {
        try {
            if (journal == null || !journal.isAbsolute() || !journal.normalize().equals(journal)
                || !match(ORIGIN, origin) || !URI.create(origin).toString().equals(origin)
                || !match(UUID, service) || !match(UUID, generation) || service.equals(generation)
                || issuerSpki == null || issuerSpki.length > 128 || templateBytes == null
                || templateBytes.length < 1 || templateBytes.length > 16384
                || !match(HEX, issuerPin) || !match(HEX, templatePin)) throw refused();
            byte[] keyBytes = issuerSpki.clone(), templateCopy = templateBytes.clone();
            if (!digest(keyBytes).equals(issuerPin) || !digest(templateCopy).equals(templatePin)) throw refused();
            this.issuer = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(keyBytes));
            if (!Arrays.equals(issuer.getEncoded(), keyBytes)) throw refused();
            this.template = new String(templateCopy, StandardCharsets.UTF_8);
            if (!Arrays.equals(utf8(template), templateCopy) || !template.contains("{dataset}")) throw refused();
            this.root = journal;
            this.origin = origin;
            this.service = service;
            this.generation = generation;
            PosixFileAttributes a = attrs(root);
            this.owner = a.owner();
            this.rootKey = a.fileKey();
            checkRoot();
        } catch (Exception ex) { throw refused(); }
    }

    private static IOException refused() {
        return new IOException("Native dataset creation intent refused");
    }
    private static boolean match(Pattern pattern, String value) {
        return value != null && pattern.matcher(value).matches();
    }
    private static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static String digest(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
    private static PosixFileAttributes attrs(Path path) throws IOException {
        return Files.readAttributes(path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }
    private static long links(Path file) throws IOException {
        return ((Number)Files.getAttribute(file,"unix:nlink",LinkOption.NOFOLLOW_LINKS)).longValue();
    }
    private static boolean stable(PosixFileAttributes before,PosixFileAttributes after) {
        return before.fileKey()!=null && before.fileKey().equals(after.fileKey()) && after.isRegularFile() &&
            before.size()==after.size() && before.owner().equals(after.owner()) &&
            before.permissions().equals(after.permissions()) && before.lastModifiedTime().equals(after.lastModifiedTime());
    }
    private void checkRoot() throws IOException {
        PosixFileAttributes a = attrs(root);
        if (!a.isDirectory() || rootKey == null || !rootKey.equals(a.fileKey())
            || !owner.equals(a.owner()) || !a.permissions().equals(PRIVATE_DIR)
            || !root.toRealPath().equals(root)) throw refused();
        Path marker = root.resolve("generation");
        PosixFileAttributes m = attrs(marker);
        byte[] expected = utf8(service + "\n" + generation + "\n");
        if (!m.isRegularFile() || m.fileKey()==null || links(marker)!=1 || !owner.equals(m.owner()) || !m.permissions().equals(PRIVATE_FILE)
            || m.size() != expected.length) throw refused();
        try (FileChannel file = FileChannel.open(marker, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer b = ByteBuffer.allocate(expected.length + 1);
            while (b.hasRemaining() && file.read(b) > 0) { /* bounded regular file */ }
            if (b.position() != expected.length || !stable(m,attrs(marker)) || links(marker)!=1 ||
                !Arrays.equals(expected, Arrays.copyOf(b.array(), b.position())))
                throw refused();
        }
    }
    private static void checkTime(Claim c) throws IOException { checkClaimTime(c,false); }
    private static void checkClaimTime(Claim c, boolean historical) throws IOException {
        long now = System.currentTimeMillis();
        if (c.issuedAtMs() <= 0 || c.expiresAtMs() > MAX_SAFE || c.issuedAtMs() > MAX_SAFE
            || c.expiresAtMs() - c.issuedAtMs() < 1000 || c.expiresAtMs() - c.issuedAtMs() > 120000
            || c.issuedAtMs() > now || (!historical && now >= c.expiresAtMs())) throw refused();
    }
    private void syncDirectory() throws IOException {
        try (FileChannel dir = FileChannel.open(root, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            dir.force(true);
        }
    }
    private void reserve(String name, byte[] bytes) throws IOException {
        checkRoot();
        // CREATE_NEW is atomic across independent processes on the same
        // qualified filesystem. A partial or empty file is still a denial.
        try (FileChannel file = FileChannel.open(root.resolve(name),
                 Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
                 PosixFilePermissions.asFileAttribute(PRIVATE_FILE))) {
            ByteBuffer b = ByteBuffer.wrap(bytes);
            while (b.hasRemaining()) {
                if (file.write(b) <= 0) throw refused();
            }
            file.force(true);
        }
        syncDirectory();
        checkRoot();
    }

    private byte[] claimPayload(Claim c) {
        // All interpolated strings are restricted ASCII without JSON
        // escape characters. The fixed order matches dataset-claim-codec.
        String json = "[1,\"" + origin + "/provider\",\"urn:activitypods:dataset-admin:v1\",\""
            + c.dataset() + "\",\"" + c.ownerWebid() + "\",\"" + c.reservationId() + "\",\""
            + c.nonce() + "\"," + c.issuedAtMs() + "," + c.expiresAtMs() + "]";
        byte[] jsonBytes = utf8(json);
        return ByteBuffer.allocate(DOMAIN.length + jsonBytes.length).put(DOMAIN).put(jsonBytes).array();
    }
    private static String quoted(String value) throws IOException {
        if (value.length() < 2 || value.charAt(0) != '"' || value.charAt(value.length()-1) != '"')
            throw refused();
        return value.substring(1,value.length()-1);
    }

    /**
     * Canonical transport boundary for a future fixed storage-only endpoint.
     * Accept only the exact Node codec's signed bytes, not independently
     * parsed JSON fields, a mutable object, or an arbitrary assembler.
     * Transport authentication, duplicate header rejection, SQL permit and
     * Jena endpoint registration remain outside this nonactivated primitive.
     */
    public Intent admitCanonical(String payloadBase64url, String signature, byte[] assembler) throws IOException {
        return admit(parseCanonical(payloadBase64url,signature),assembler);
    }
    private Claim parseCanonical(String payloadBase64url, String signature) throws IOException {
        try {
            if (payloadBase64url == null || payloadBase64url.length() > 2731
                || !payloadBase64url.matches("[A-Za-z0-9_-]+")) throw refused();
            byte[] payload = Base64.getUrlDecoder().decode(payloadBase64url);
            if (payload.length <= DOMAIN.length || payload.length > 2048
                || !Base64.getUrlEncoder().withoutPadding().encodeToString(payload).equals(payloadBase64url)
                || !Arrays.equals(DOMAIN, Arrays.copyOf(payload, DOMAIN.length))) throw refused();
            byte[] jsonBytes = Arrays.copyOfRange(payload, DOMAIN.length, payload.length);
            String json = new String(jsonBytes, StandardCharsets.UTF_8);
            if (!Arrays.equals(utf8(json), jsonBytes) || !json.startsWith("[") || !json.endsWith("]"))
                throw refused();
            String[] f = json.substring(1, json.length()-1).split(",",-1);
            if (f.length != 9 || !f[0].equals("1") || !quoted(f[1]).equals(origin + "/provider")
                || !quoted(f[2]).equals("urn:activitypods:dataset-admin:v1")) throw refused();
            Claim claim = new Claim(quoted(f[3]),quoted(f[4]),quoted(f[5]),quoted(f[6]),
                Long.parseLong(f[7]),Long.parseLong(f[8]),signature);
            if (!Arrays.equals(payload, claimPayload(claim))) throw refused();
            return claim;
        } catch (Exception ex) { throw refused(); }
    }

    /**
     * Verify the exact existing Node issuer codec, then exclusively reserve
     * the reservation and dataset names, in that order. Success is returned
     * only after both files and their directory are synchronized. No replay
     * may obtain another success, including after a partial failure.
     * The generation marker is a mount guard, NOT independent lineage proof.
     */
    private record Material(Intent intent, byte[] bytes) {}
    private Material verify(Claim c, byte[] suppliedAssembler, boolean historical) throws IOException {
        try {
            if (c == null || !match(DATASET, c.dataset()) || !match(UUID, c.reservationId())
                || !c.reservationId().equals(c.nonce()) || !(origin + "/" + c.dataset()).equals(c.ownerWebid())
                || c.signature() == null || !c.signature().matches("[A-Za-z0-9_-]{86}")
                || suppliedAssembler == null || suppliedAssembler.length > 16384) throw refused();
            checkClaimTime(c,historical);
            byte[] payload = claimPayload(c);
            byte[] sig = Base64.getUrlDecoder().decode(c.signature());
            if (sig.length != 64 || !Base64.getUrlEncoder().withoutPadding().encodeToString(sig).equals(c.signature()))
                throw refused();
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(issuer);
            verifier.update(payload);
            if (!verifier.verify(sig)) throw refused();
            byte[] rendered = utf8(template.replace("{dataset}", c.dataset()));
            if (rendered.length > 16384 || !Arrays.equals(rendered, suppliedAssembler)) throw refused();
            String ticketHash = digest(ByteBuffer.allocate(payload.length + sig.length).put(payload).put(sig).array());
            String assemblerHash = digest(rendered);
            byte[] intent = utf8("[1,\"paper.dataset.creation-intent.v1\",\"" + service + "\",\"" + generation
                + "\",\"" + ticketHash + "\",\"" + assemblerHash + "\",\""
                + Base64.getUrlEncoder().withoutPadding().encodeToString(payload) + "\",\"" + c.signature() + "\"]");
            return new Material(new Intent(c.dataset(),c.reservationId(),ticketHash,assemblerHash,
                service,generation,c.issuedAtMs(),c.expiresAtMs()),intent);
        } catch (Exception ex) { throw refused(); }
    }
    Intent admit(Claim c, byte[] suppliedAssembler) throws IOException {
        try {
            Material material = verify(c,suppliedAssembler,false);
            checkTime(c);
            reserve("reservation-" + c.reservationId(),material.bytes());
            checkTime(c);
            reserve("dataset-" + c.dataset(),material.bytes());
            checkTime(c);
            return material.intent();
        } catch (Exception ex) {
            // An ambiguous force/close must never release or retry a slot.
            throw refused();
        }
    }
    private byte[] readSlot(String name) throws IOException {
        checkRoot();
        Path file = root.resolve(name);
        PosixFileAttributes a = attrs(file);
        if (!a.isRegularFile() || a.fileKey()==null || links(file)!=1 || !owner.equals(a.owner()) || !a.permissions().equals(PRIVATE_FILE) ||
            a.size() < 1 || a.size() > 4096) throw refused();
        try (FileChannel ch = FileChannel.open(file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer b = ByteBuffer.allocate((int)a.size()+1);
            while (b.hasRemaining() && ch.read(b) > 0) { /* bounded */ }
            if (b.position() != a.size() || !stable(a,attrs(file)) || links(file)!=1) throw refused();
            checkRoot();
            return Arrays.copyOf(b.array(),b.position());
        }
    }

    /**
     * Historical read-only restart check. It verifies both exact durable slots
     * against the original issuer signature and current pinned template, even
     * after expiry. It never calls reserve(), renews a lease or permits creation.
     */
    public Intent recorded(String dataset) throws IOException {
        try {
            if (!match(DATASET,dataset)) throw refused();
            byte[] raw = readSlot("dataset-"+dataset);
            String text = new String(raw,StandardCharsets.UTF_8);
            if (!Arrays.equals(raw,utf8(text)) || !text.startsWith("[") || !text.endsWith("]")) throw refused();
            String[] fields = text.substring(1,text.length()-1).split(",",-1);
            if (fields.length != 8 || !fields[0].equals("1") ||
                !quoted(fields[1]).equals("paper.dataset.creation-intent.v1")) throw refused();
            Claim claim = parseCanonical(quoted(fields[6]),quoted(fields[7]));
            if (!dataset.equals(claim.dataset())) throw refused();
            Material verified = verify(claim,utf8(template.replace("{dataset}",dataset)),true);
            if (!Arrays.equals(raw,verified.bytes()) ||
                !Arrays.equals(raw,readSlot("reservation-"+claim.reservationId()))) throw refused();
            return verified.intent();
        } catch (Exception ex) { throw refused(); }
    }
}
