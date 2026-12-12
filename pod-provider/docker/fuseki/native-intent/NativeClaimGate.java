package org.activitypods.paper.storage;

import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.PosixFileAttributes;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Base64;
import java.util.Enumeration;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import javax.servlet.http.HttpServletRequest;
import org.apache.shiro.SecurityUtils;
import org.apache.jena.fuseki.server.FusekiVocab;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.riot.Lang;
import org.apache.jena.riot.RDFDataMgr;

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
            if (!MODE.equals(env("PAPER_NATIVE_GATE_MODE"))) throw refused();
            if(args.length==4 && args[0].equals("capture-snapshot")){
                byte[] manifest=instance().captureSnapshot(args[1],args[2],args[3]);
                System.out.println("PAPER_SCOPED_SNAPSHOT "+sha(manifest));
                return;
            }
            if(args.length==3 && args[0].equals("inspect-event")){
                var evidence=instance().inspectEvent(args[1],args[2]);
                System.out.println("PAPER_LOCAL_EVENT "+Base64.getEncoder().encodeToString(evidence[0])+" "+Base64.getEncoder().encodeToString(evidence[1])+" "+Base64.getEncoder().encodeToString(evidence[2]));
                return;
            }
            if (args.length != 1) throw refused();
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
            NativeClaimGate gate = instance();
            if (args[0].equals("existing")) gate.validateRestart();
        } catch (NativeSnapshotCapture.CapacityRefused ex) {
            System.err.println("Scoped snapshot destination capacity insufficient");
            System.exit(65);
        } catch (Exception | LinkageError ex) {
            System.err.println("Native gate bootstrap refused");
            System.exit(64);
        }
    }

    static String single(HttpServletRequest req, String name, boolean required) throws IOException {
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
    public static void tagResponse(javax.servlet.http.HttpServletResponse res) {
        res.setHeader("X-Paper-Native-Protocol","1");
        res.setHeader("X-Paper-Storage-Service",System.getenv("PAPER_NATIVE_STORAGE_SERVICE_ID"));
        res.setHeader("X-Paper-Storage-Generation",System.getenv("PAPER_FUSEKI_GENERATION_ID"));
    }
    public static void assertStorageScope(HttpServletRequest req) throws IOException {
        if (!env("PAPER_NATIVE_STORAGE_SERVICE_ID").equals(single(req,"X-Paper-Storage-Service",true)) ||
            !env("PAPER_FUSEKI_GENERATION_ID").equals(single(req,"X-Paper-Storage-Generation",true))) throw refused();
    }
    void assertReadClaim(String dataset,String reservation) throws IOException {
        var intent=journal.recorded(dataset);
        if (!intent.reservationId().equals(reservation) ||
            !env("PAPER_NATIVE_STORAGE_SERVICE_ID").equals(intent.storageServiceId()) ||
            !env("PAPER_FUSEKI_GENERATION_ID").equals(intent.storageGenerationId())) throw refused();
    }
    public static void assertLive(NativeCreationIntent.Intent intent) throws IOException {
        long now=System.currentTimeMillis();
        if (now<intent.issuedAtMs() || now>=intent.expiresAtMs()) throw refused();
    }

    public record Prepared(NativeCreationIntent.Intent intent, byte[] assembler,long deadlineNanos) {}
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
        assertStorageScope(req);
        String payload = single(req,"X-Paper-Claim-Payload",true);
        String signature = single(req,"X-Paper-Claim-Signature",true);
        if (payload.length() > 2731 || signature.length() != 86) throw refused();
        // Bound elapsed body admission, not just the connector idle timeout.
        // A blocked read still relies on Jetty's configured idle timeout.
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        byte[] bytes = new byte[n];
        var input = req.getInputStream();
        int offset=0;
        while(offset<n){
            if(System.nanoTime()-deadline>=0)throw refused();
            int count=input.read(bytes,offset,n-offset);
            if(count<=0)throw refused();
            offset+=count;
        }
        if(System.nanoTime()-deadline>=0 || input.read()!=-1)throw refused();
        long start=System.nanoTime(), wall=System.currentTimeMillis();
        var intent = journal.admitCanonical(payload,signature,bytes);
        assertLive(intent);
        long remaining=intent.expiresAtMs()-wall;
        if(remaining<=0 || remaining>120000)throw refused();
        return new Prepared(intent,bytes,start+TimeUnit.MILLISECONDS.toNanos(remaining));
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
    private static byte[] readPrivate(Path path,int max) throws IOException {
        return readPrivate(path,max,1);
    }
    private static byte[] readPrivate(Path path,int max,int links) throws IOException {
        if (!path.getParent().toRealPath().equals(path.getParent())) throw refused();
        var a = Files.readAttributes(path,PosixFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if (!Files.getAttribute(path,"unix:dev",LinkOption.NOFOLLOW_LINKS).equals(
             Files.getAttribute(JOURNAL,"unix:dev",LinkOption.NOFOLLOW_LINKS)) ||
            ((Number)Files.getAttribute(path,"unix:nlink",LinkOption.NOFOLLOW_LINKS)).intValue()!=links ||
            !a.isRegularFile() || !a.owner().equals(Files.getOwner(JOURNAL,LinkOption.NOFOLLOW_LINKS)) ||
            !a.permissions().equals(PosixFilePermissions.fromString("rw-------")) ||
            a.size() < 1 || a.size() > max || a.fileKey() == null) throw refused();
        try (FileChannel ch = FileChannel.open(path,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer b = ByteBuffer.allocate((int)a.size()+1);
            while (b.hasRemaining() && ch.read(b)>0) { /* bounded */ }
            var after = Files.readAttributes(path,PosixFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            if (b.position()!=a.size() || !a.fileKey().equals(after.fileKey()) || a.size()!=after.size() ||
                !a.permissions().equals(after.permissions()) || !a.owner().equals(after.owner()) ||
                !a.lastModifiedTime().equals(after.lastModifiedTime()) ||
                ((Number)Files.getAttribute(path,"unix:nlink",LinkOption.NOFOLLOW_LINKS)).intValue()!=links) throw refused();
            return Arrays.copyOf(b.array(),b.position());
        }
    }
    private static byte[] readPublished(NativeCreationIntent.Intent intent,Path config) throws IOException {
        if (!config.equals(ROOT.resolve("configuration").resolve(intent.dataset()+".ttl"))) throw refused();
        Path staged = JOURNAL.resolve("configuration-"+intent.reservationId());
        byte[] bytes = readPrivate(config,65536,2);
        if (!Arrays.equals(bytes,readPrivate(staged,65536,2)) || !Files.isSameFile(config,staged)) throw refused();
        return bytes;
    }
    private static byte[] registrationRecord(NativeCreationIntent.Intent intent,byte[] config,byte[] layout) throws IOException {
        try {
            String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(config));
            String layoutHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(layout));
            // This is a LOCAL post-registration acknowledgement, never a
            // storage-native commit event or independent witness receipt.
            return ("[1,\"paper.dataset.local-registration.v1\",\""+intent.storageServiceId()+"\",\""+
                intent.storageGenerationId()+"\",\""+intent.dataset()+"\",\""+intent.reservationId()+"\",\""+
                intent.ticketSha256()+"\",\""+intent.assemblerSha256()+"\",\""+hash+"\",\""+layoutHash+"\"]").getBytes(StandardCharsets.UTF_8);
        } catch (Exception ex) { throw refused(); }
    }
    private static Set<String> checkPhysical(NativeCreationIntent.Intent intent,byte[] bytes) throws IOException {
        Path db = ROOT.resolve("databases");
        if (!db.toRealPath().equals(db)) throw refused();
        String data = db.resolve(intent.dataset()).toString();
        Set<String> actual = new HashSet<>();
        var model = ModelFactory.createDefaultModel();
        try {
            RDFDataMgr.read(model,new ByteArrayInputStream(bytes),Lang.TURTLE);
            var services = model.listStatements(null,FusekiVocab.pServiceName,(RDFNode)null).toList();
            if (services.size()!=1 || !services.get(0).getObject().isLiteral() ||
                !intent.dataset().equals(services.get(0).getObject().asLiteral().getLexicalForm())) throw refused();
            for (RDFNode node : model.listObjectsOfProperty(model.createProperty("http://jena.apache.org/2016/tdb#location")).toList()) {
                if (!node.isLiteral() || !actual.add(node.asLiteral().getLexicalForm())) throw refused();
            }
            if (!actual.equals(Set.of(data,data+"Acl")) && !actual.equals(Set.of(data,data+"Acl",data+"Mirror")))
                throw refused();
            for (String location : actual) {
                Path physical = Path.of(location);
                if (!Files.isDirectory(physical,LinkOption.NOFOLLOW_LINKS) || !physical.toRealPath().equals(physical))
                    throw refused();
                try (var entries = Files.newDirectoryStream(physical)) {
                    if (!entries.iterator().hasNext()) throw refused();
                }
            }
        } catch (RuntimeException ex) { throw refused(); }
        finally { model.close(); }
        return Set.copyOf(actual);
    }

    public void markPhysicalLayout(NativeCreationIntent.Intent intent,byte[] config) throws IOException {
        assertLive(intent);
        if (!intent.equals(journal.recorded(intent.dataset()))) throw refused();
        byte[] layout=NativePhysicalLayout.capture(checkPhysical(intent,config),true);
        assertLive(intent);
        exclusiveFile(JOURNAL.resolve("layout-"+intent.reservationId()),layout);
        assertLive(intent);
    }
    private static byte[] verifiedLayout(NativeCreationIntent.Intent intent,byte[] config) throws IOException {
        byte[] recorded=readPrivate(JOURNAL.resolve("layout-"+intent.reservationId()),65536);
        if(!Arrays.equals(recorded,NativePhysicalLayout.capture(checkPhysical(intent,config),false)))throw refused();
        return recorded;
    }

    public void markRegistered(NativeCreationIntent.Intent intent,Path config) throws IOException {
        assertLive(intent);
        if (!intent.equals(journal.recorded(intent.dataset()))) throw refused();
        byte[] bytes = readPublished(intent,config);
        byte[] layout=verifiedLayout(intent,bytes);
        assertLive(intent);
        exclusiveFile(JOURNAL.resolve("registered-"+intent.reservationId()),registrationRecord(intent,bytes,layout));
        assertLive(intent);
    }

    private static String sha(byte[] bytes) throws IOException {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
        catch(Exception ex){throw refused();}
    }
    private static long leaseSample(NativeCreationIntent.Intent intent,long deadline,long floor) throws IOException {
        long now=System.currentTimeMillis();
        if(System.nanoTime()-deadline>=0 || now<floor || now<intent.issuedAtMs() || now>=intent.expiresAtMs())throw refused();
        return now;
    }
    private static byte[] eventRecord(NativeCreationIntent.Intent intent,String eventId,long observed,
                                      byte[] registration) throws IOException {
        return ("[1,\"paper.dataset.local-creation-event.v1\",\""+env("PAPER_NATIVE_PROVIDER_ORIGIN")+"\",\""+
            intent.dataset()+"\",\""+intent.reservationId()+"\",\""+intent.ticketSha256()+"\",\""+
            intent.assemblerSha256()+"\",\""+intent.storageServiceId()+"\",\""+intent.storageGenerationId()+"\",\""+
            eventId+"\","+observed+",\""+sha(registration)+"\"]").getBytes(StandardCharsets.UTF_8);
    }
    private static byte[] sealRecord(byte[] event,long afterForce) throws IOException {
        return ("[1,\"paper.dataset.local-event-seal.v1\",\""+sha(event)+"\","+afterForce+"]").getBytes(StandardCharsets.UTF_8);
    }
    /**
     * Called only after the actual Jena system commit and forced local
     * registration record, while the endpoint remains offline. This is
     * local evidence, not an independent physical commit timestamp.
     * Sample again AFTER forcing event bytes and parent directory; an
     * unsealed/expired event must not activate or be adopted at startup.
     */
    public void markCreationEvent(Prepared prepared,Path config) throws IOException {
        var intent=prepared.intent();
        if(!intent.equals(journal.recorded(intent.dataset())))throw refused();
        byte[] bytes=readPublished(intent,config),layout=verifiedLayout(intent,bytes);
        byte[] registration=readPrivate(JOURNAL.resolve("registered-"+intent.reservationId()),4096);
        if(!Arrays.equals(registration,registrationRecord(intent,bytes,layout)))throw refused();
        long observed=leaseSample(intent,prepared.deadlineNanos(),intent.issuedAtMs());
        byte[] event=eventRecord(intent,UUID.randomUUID().toString(),observed,registration);
        exclusiveFile(JOURNAL.resolve("event-"+intent.reservationId()),event);
        long afterForce=leaseSample(intent,prepared.deadlineNanos(),observed);
        exclusiveFile(JOURNAL.resolve("sealed-"+intent.reservationId()),sealRecord(event,afterForce));
        leaseSample(intent,prepared.deadlineNanos(),afterForce);
    }
    private static long decimal(String raw) throws IOException {
        if(!raw.matches("[1-9][0-9]{0,15}"))throw refused();
        try { long n=Long.parseLong(raw); if(n>9007199254740991L)throw refused();return n; }
        catch(NumberFormatException ex){throw refused();}
    }
    private static byte[][] verifiedEvent(NativeCreationIntent.Intent intent,byte[] registration) throws IOException {
        byte[] event=readPrivate(JOURNAL.resolve("event-"+intent.reservationId()),4096);
        byte[] seal=readPrivate(JOURNAL.resolve("sealed-"+intent.reservationId()),4096);
        String[] fields=new String(event,StandardCharsets.UTF_8).split(",",-1);
        String[] seals=new String(seal,StandardCharsets.UTF_8).split(",",-1);
        if(fields.length!=12 || seals.length!=4 || !seals[3].endsWith("]") ||
           !fields[9].matches("\"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\""))throw refused();
        long observed=decimal(fields[10]),after=decimal(seals[3].substring(0,seals[3].length()-1));
        if(observed<intent.issuedAtMs() || after<observed || after>=intent.expiresAtMs() ||
           after>System.currentTimeMillis())throw refused();
        if(!Arrays.equals(event,eventRecord(intent,fields[9].substring(1,fields[9].length()-1),observed,registration)) ||
           !Arrays.equals(seal,sealRecord(event,after)))throw refused();
        return new byte[][]{event,seal};
    }
    private byte[] captureSnapshot(String dataset,String reservation,String snapshot)throws IOException{
        var intent=journal.recorded(dataset);
        if(!intent.reservationId().equals(reservation))throw refused();
        byte[] config=readPublished(intent,ROOT.resolve("configuration").resolve(dataset+".ttl"));
        byte[] layout=verifiedLayout(intent,config);
        byte[] registration=readPrivate(JOURNAL.resolve("registered-"+reservation),4096);
        if(!Arrays.equals(registration,registrationRecord(intent,config,layout)))throw refused();
        byte[][] event=verifiedEvent(intent,registration);
        byte[] generation=readPrivate(JOURNAL.resolve("generation"),128);
        if(!Arrays.equals(generation,(intent.storageServiceId()+"\n"+intent.storageGenerationId()+"\n").getBytes(StandardCharsets.UTF_8)))throw refused();
        byte[] datasetSlot=readPrivate(JOURNAL.resolve("dataset-"+dataset),4096);
        byte[] reservationSlot=readPrivate(JOURNAL.resolve("reservation-"+reservation),4096);
        if(!Arrays.equals(datasetSlot,reservationSlot)||!intent.equals(journal.recorded(dataset)))throw refused();
        // The authorized controller passes the verified exact SQL ticket,
        // assembler and remaining grant lease; compare again inside Jena.
        // Absent values are allowed only by the nonactivated raw fixture.
        String ticketPin=System.getenv("PAPER_NATIVE_ACQUISITION_TICKET_SHA256");
        String assemblerPin=System.getenv("PAPER_NATIVE_ACQUISITION_ASSEMBLER_SHA256");
        String expires=System.getenv("PAPER_NATIVE_ACQUISITION_EXPIRES_AT_MS");
        if(ticketPin!=null||assemblerPin!=null||expires!=null){
            if(!intent.ticketSha256().equals(ticketPin)||!intent.assemblerSha256().equals(assemblerPin)||
               expires==null||!expires.matches("[1-9][0-9]{0,15}")||
               Long.parseLong(expires)<=System.currentTimeMillis())throw refused();
        }
        return NativeSnapshotCapture.capture(intent,snapshot,layout,java.util.Map.of(
          "configuration/"+dataset+".ttl",config,"native-intent/configuration-"+reservation,config,
          "native-intent/generation",generation,"native-intent/dataset-"+dataset,datasetSlot,
          "native-intent/reservation-"+reservation,reservationSlot,"native-intent/layout-"+reservation,layout,
          "native-intent/registered-"+reservation,registration,"native-intent/event-"+reservation,event[0],
          "native-intent/sealed-"+reservation,event[1]));
    }

    /** Read-only exact scoped inspection. No HTTP route, signer or mutation. */
    private byte[][] inspectEvent(String dataset,String reservation) throws IOException {
        var intent=journal.recorded(dataset);
        if(!intent.reservationId().equals(reservation))throw refused();
        byte[] config=readPublished(intent,ROOT.resolve("configuration").resolve(dataset+".ttl"));
        byte[] layout=verifiedLayout(intent,config);
        byte[] registration=readPrivate(JOURNAL.resolve("registered-"+reservation),4096);
        if(!Arrays.equals(registration,registrationRecord(intent,config,layout)))throw refused();
        byte[][] event=verifiedEvent(intent,registration);
        return new byte[][]{event[0],event[1],registration};
    }

    /**
     * Before Fuseki can read its configuration directory on a restart, check
     * each published service against the original two intent slots, exact
     * staged bytes, and a post-registration acknowledgement. Refuse the
     * entire startup on an ambiguous service; never create missing dirs or
     * repair a journal. This checks namespace/record integrity, NOT the
     * completeness of every TDB2 file or independent storage durability.
     */
    private void validateRestart() throws IOException {
        Path configs = ROOT.resolve("configuration");
        if (!Files.isDirectory(configs,LinkOption.NOFOLLOW_LINKS) || !configs.toRealPath().equals(configs)) throw refused();
        try (var entries = Files.newDirectoryStream(configs)) {
            for (Path config : entries) {
                String name = config.getFileName().toString();
                if (!name.matches("claimtest-[a-z0-9]{8,24}\\.ttl")) throw refused();
                var intent = journal.recorded(name.substring(0,name.length()-4));
                byte[] bytes = readPublished(intent,config);
                byte[] layout=verifiedLayout(intent,bytes);
                byte[] registration=readPrivate(JOURNAL.resolve("registered-"+intent.reservationId()),4096);
                if (!Arrays.equals(registrationRecord(intent,bytes,layout),registration)) throw refused();
                verifiedEvent(intent,registration);
            }
        }
        // Reverse check: loss of a published config cannot hide an acknowledged
        // registration. Stream over entries; never load an account-wide index.
        try(var records=Files.newDirectoryStream(JOURNAL,"registered-*")){
            for(Path record:records){
                byte[] raw=readPrivate(record,4096);
                String value=new String(raw,StandardCharsets.UTF_8);
                String[] fields=value.split(",",-1);
                if(fields.length!=10 || !fields[4].matches("\"claimtest-[a-z0-9]{8,24}\""))throw refused();
                String dataset=fields[4].substring(1,fields[4].length()-1);
                var intent=journal.recorded(dataset);
                if(!record.getFileName().toString().equals("registered-"+intent.reservationId()))throw refused();
                byte[] config=readPublished(intent,configs.resolve(dataset+".ttl"));
                byte[] layout=readPrivate(JOURNAL.resolve("layout-"+intent.reservationId()),65536);
                if(!Arrays.equals(raw,registrationRecord(intent,config,layout)))throw refused();
            }
        }
        // A published configuration and its acknowledgement can both be lost.
        // Independently retained staged/layout entries still make that state
        // ambiguous. Refuse startup rather than silently forgetting a service.
        for(String prefix : new String[]{"configuration-","layout-","event-","sealed-"}){
            try(var records=Files.newDirectoryStream(JOURNAL,prefix+"*")){
                for(Path record:records){
                    String suffix=record.getFileName().toString().substring(prefix.length());
                    if(!suffix.matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"))throw refused();
                    readPrivate(JOURNAL.resolve("registered-"+suffix),4096);
                }
            }
        }
    }

}
