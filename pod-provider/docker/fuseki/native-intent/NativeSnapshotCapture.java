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
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/**
 * Scoped, bounded copy from a stopped volume under the inspector's shared
 * lock. Never open a Jena database, never copy another Pod or system store.
 * A manifest is published only after copying and forcing all selected bytes.
 * No independent administration, crash consistency or lineage is asserted.
 */
final class NativeSnapshotCapture {
    private static final Path SOURCE=Path.of("/fuseki"), DEST=Path.of("/snapshot");
    private static final long MAX_BYTES=2L*1024*1024*1024;
    private static final int MAX_FILES=400;
    private static final String UUID="[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}";
    private static IOException refused(){return new IOException("Scoped snapshot capture refused");}
    static final class CapacityRefused extends IOException {
        CapacityRefused(){super("Scoped snapshot destination capacity insufficient");}
    }
    private record Stamp(Map<String,Object> attrs,long size) {}
    private static Stamp stamp(Path file,boolean directory) throws IOException {
        if(!file.toRealPath().equals(file))throw refused();
        var a=Files.readAttributes(file,"unix:dev,ino,nlink,uid,mode,size,lastModifiedTime,ctime,isRegularFile,isDirectory",LinkOption.NOFOLLOW_LINKS);
        if(!(Boolean)a.get(directory?"isDirectory":"isRegularFile") || (((Number)a.get("mode")).intValue()&0022)!=0)throw refused();
        return new Stamp(a,((Number)a.get("size")).longValue());
    }
    private static void boundary(Stamp root,Stamp file)throws IOException{
        if(!root.attrs().get("dev").equals(file.attrs().get("dev")) ||
           !root.attrs().get("uid").equals(file.attrs().get("uid")))throw refused();
    }
    private static void deadline(long end)throws IOException{
        String expires=System.getenv("PAPER_NATIVE_ACQUISITION_EXPIRES_AT_MS");
        if(System.nanoTime()-end>=0 || (expires!=null && System.currentTimeMillis()>=Long.parseLong(expires)))throw refused();
    }
    private static MessageDigest digest()throws IOException{
        try{return MessageDigest.getInstance("SHA-256");}catch(Exception ex){throw refused();}
    }
    private static String hex(byte[] bytes){return HexFormat.of().formatHex(bytes);}
    private static void mkdir(Path p)throws IOException{
        Files.createDirectory(p,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
    }
    private static void parents(Path root,Path parent)throws IOException{
        Path current=root;
        for(Path part:root.relativize(parent)){
            current=current.resolve(part);
            if(Files.notExists(current,LinkOption.NOFOLLOW_LINKS))mkdir(current);
            if(!current.toRealPath().equals(current)||!Files.isDirectory(current,LinkOption.NOFOLLOW_LINKS)||
               !Files.getPosixFilePermissions(current,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rwx------")))throw refused();
        }
    }
    static byte[] capture(NativeCreationIntent.Intent intent,String snapshot,byte[] layout,
                          Map<String,byte[]> verified)throws IOException{
        if(!snapshot.matches(UUID)||Set.of(intent.reservationId(),intent.storageServiceId(),intent.storageGenerationId()).contains(snapshot))throw refused();
        long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(90);
        var source=stamp(SOURCE,true);var dest=stamp(DEST,true);
        if(Files.isSameFile(SOURCE,DEST)||
           !Files.getPosixFilePermissions(DEST,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rwx------")))throw refused();
        var selected=new TreeMap<String,Stamp>();
        String dataset=intent.dataset(),reservation=intent.reservationId();
        String[] lines=new String(layout,StandardCharsets.UTF_8).split("\n",-1);
        if(lines.length<2||!lines[0].equals("paper.dataset.local-physical-layout.v1")||!lines[lines.length-1].isEmpty())throw refused();
        for(int i=1;i<lines.length-1;i++){
            String[] fields=lines[i].split(" ",-1);
            if(fields.length!=2)throw refused();
            String name=fields[0];
            if(!name.matches(dataset+"(Acl|Mirror)?/(Data-0001/)?([A-Za-z0-9_-]{1,64}\\.[A-Za-z0-9]{1,8})?"))throw refused();
            if(!name.endsWith("/"))selected.put("databases/"+name,null);
        }
        for(String name:new String[]{"generation","dataset-"+dataset,"reservation-"+reservation,
              "configuration-"+reservation,"layout-"+reservation,"registered-"+reservation,"event-"+reservation,"sealed-"+reservation})
            selected.put("native-intent/"+name,null);
        selected.put("configuration/"+dataset+".ttl",null);
        if(selected.size()<10||selected.size()>MAX_FILES||!selected.keySet().containsAll(verified.keySet()))throw refused();
        long total=0;
        for(var entry:selected.entrySet()){
            deadline(end);
            var file=SOURCE.resolve(entry.getKey());var a=stamp(file,false);boundary(source,a);
            int links=entry.getKey().equals("configuration/"+dataset+".ttl")||
                entry.getKey().equals("native-intent/configuration-"+reservation)?2:1;
            if(((Number)a.attrs().get("nlink")).intValue()!=links||a.size()<0||a.size()>MAX_BYTES-total)throw refused();
            total+=a.size();entry.setValue(a);
        }
        // The stream does not preserve sparse allocation. Require space
        // for all logical bytes plus bounded conservative metadata slack
        // before allocating a snapshot. This is not a space reservation.
        long minimum=total+16L*1024*1024+selected.size()*65536L;
        if(Files.getFileStore(DEST).getUsableSpace()<minimum)
            throw new CapacityRefused();
        // Reserve a fresh output namespace. Partial copies are never adopted
        // or overwritten. Manifest absence means ambiguous/failed capture.
        Path out=DEST.resolve(snapshot);mkdir(out);NativeClaimGate.syncDirectory(DEST);
        StringBuilder manifest=new StringBuilder("paper.dataset.scoped-snapshot.v1\n")
            .append(snapshot).append('\t').append(intent.storageServiceId()).append('\t')
            .append(intent.storageGenerationId()).append('\t').append(dataset).append('\t').append(reservation).append('\t')
            .append(intent.ticketSha256()).append('\t').append(intent.assemblerSha256()).append('\n');
        ByteBuffer buf=ByteBuffer.allocate(128*1024);
        for(var entry:selected.entrySet()){
            deadline(end);
            String name=entry.getKey();Path file=SOURCE.resolve(name),target=out.resolve(name);
            Stamp before=entry.getValue();if(!before.equals(stamp(file,false)))throw refused();
            parents(out,target.getParent());
            var hash=digest();long count=0;
            try(var in=FileChannel.open(file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS);
                var to=FileChannel.open(target,Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
                while(count<before.size()){
                    deadline(end);buf.clear();buf.limit((int)Math.min(buf.capacity(),before.size()-count));
                    int n=in.read(buf);if(n<=0)throw refused();count+=n;buf.flip();hash.update(buf.asReadOnlyBuffer());
                    while(buf.hasRemaining())if(to.write(buf)<=0)throw refused();
                }
                buf.clear();buf.limit(1);if(in.read(buf)!=-1)throw refused();
                to.force(true);
            }
            String actual=hex(hash.digest());
            if(!before.equals(stamp(file,false))||
                (verified.containsKey(name)&&!actual.equals(hex(digest().digest(verified.get(name))))))throw refused();
            NativeClaimGate.syncDirectory(target.getParent());
            manifest.append(name).append('\t').append(count).append('\t').append(actual).append('\n');
        }
        for(var entry:selected.entrySet()){
            deadline(end);if(!entry.getValue().equals(stamp(SOURCE.resolve(entry.getKey()),false)))throw refused();
        }
        // Recheck the complete physical inventory, including directories and
        // additions, against the protected layout after the content copy.
        var locations=new java.util.HashSet<String>();
        for(String name:selected.keySet())if(name.startsWith("databases/"))
            locations.add(SOURCE.resolve(name.split("/")[0]).resolve(name.split("/")[1]).toString());
        if(!java.util.Arrays.equals(layout,NativePhysicalLayout.capture(locations,false)))throw refused();
        for(String name:new String[]{"configuration","native-intent","databases"})NativeClaimGate.syncDirectory(out.resolve(name));
        for(String location:locations)NativeClaimGate.syncDirectory(out.resolve("databases").resolve(Path.of(location).getFileName()));
        byte[] bytes=manifest.toString().getBytes(StandardCharsets.UTF_8);
        if(bytes.length>65536)throw refused();
        deadline(end);
        try(var ch=FileChannel.open(out.resolve("manifest.tsv"),Set.of(StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS),
             PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))){
            ByteBuffer b=ByteBuffer.wrap(bytes);while(b.hasRemaining())if(ch.write(b)<=0)throw refused();ch.force(true);
        }
        NativeClaimGate.syncDirectory(out);NativeClaimGate.syncDirectory(DEST);
        deadline(end);
        return bytes;
    }
    /** Independent execution of readback, not independent custody. */
    private static void verify(String snapshot,String expectedHash)throws IOException{
        if(!snapshot.matches(UUID)||!expectedHash.matches("[a-f0-9]{64}"))throw refused();
        long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(90);
        Path root=DEST.resolve(snapshot),manifest=root.resolve("manifest.tsv");
        Stamp rootStamp=stamp(root,true);boundary(stamp(DEST,true),rootStamp);
        if(!Files.getPosixFilePermissions(root,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rwx------")))throw refused();
        Stamp ms=stamp(manifest,false);boundary(rootStamp,ms);
        if(ms.size()<1||ms.size()>65536||((Number)ms.attrs().get("nlink")).intValue()!=1||
           !Files.getPosixFilePermissions(manifest,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rw-------")))throw refused();
        byte[] bytes;
        try(var in=Files.newInputStream(manifest,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){
            bytes=in.readNBytes(65537);
        }
        if(bytes.length!=ms.size()||!ms.equals(stamp(manifest,false))||!hex(digest().digest(bytes)).equals(expectedHash))throw refused();
        String text=new String(bytes,StandardCharsets.UTF_8);
        if(!java.util.Arrays.equals(bytes,text.getBytes(StandardCharsets.UTF_8)))throw refused();
        String[] lines=text.split("\n",-1);
        if(lines.length<13||lines.length>MAX_FILES+3||!lines[0].equals("paper.dataset.scoped-snapshot.v1")||!lines[lines.length-1].isEmpty())throw refused();
        String[] scope=lines[1].split("\t",-1);
        if(scope.length!=7||!scope[0].equals(snapshot)||!scope[1].matches(UUID)||!scope[2].matches(UUID)||
           !scope[3].matches("claimtest-[a-z0-9]{8,24}")||!scope[4].matches(UUID)||
           Set.of(scope[0],scope[1],scope[2],scope[4]).size()!=4||
           !scope[5].matches("[a-f0-9]{64}")||!scope[6].matches("[a-f0-9]{64}"))throw refused();
        String ds=scope[3],r=scope[4];
        var required=new java.util.HashSet<String>();
        for(String name:new String[]{"generation","dataset-"+ds,"reservation-"+r,"configuration-"+r,
          "layout-"+r,"registered-"+r,"event-"+r,"sealed-"+r})required.add("native-intent/"+name);
        required.add("configuration/"+ds+".ttl");
        var expectedFiles=new java.util.HashSet<Path>();expectedFiles.add(manifest);
        var expectedDirs=new java.util.HashSet<Path>();expectedDirs.add(root);
        var stamps=new TreeMap<String,Stamp>();
        var hashes=new TreeMap<String,String>();
        var physical=new java.util.TreeSet<String>();
        long total=0;String last="";
        ByteBuffer buf=ByteBuffer.allocate(128*1024);
        for(int i=2;i<lines.length-1;i++){
            deadline(end);
            String[] fields=lines[i].split("\t",-1);
            if(fields.length!=3||!fields[1].matches("0|[1-9][0-9]{0,9}")||!fields[2].matches("[a-f0-9]{64}"))throw refused();
            String name=fields[0];
            if(name.compareTo(last)<=0||(!required.remove(name)&&
               !name.matches("databases/"+ds+"(Acl|Mirror)?/(tdb\\.(lock|cfg)|Data-0001/[A-Za-z0-9_-]{1,64}\\.[A-Za-z0-9]{1,8})")))throw refused();
            last=name;long size=Long.parseLong(fields[1]);if(size>MAX_BYTES-total)throw refused();total+=size;
            Path file=root.resolve(name);Stamp before=stamp(file,false);boundary(rootStamp,before);
            if(before.size()!=size||((Number)before.attrs().get("nlink")).intValue()!=1||
               !Files.getPosixFilePermissions(file,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rw-------")))throw refused();
            var hash=digest();long count=0;
            try(var in=FileChannel.open(file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){
                while(count<size){deadline(end);buf.clear();buf.limit((int)Math.min(buf.capacity(),size-count));
                    int n=in.read(buf);if(n<=0)throw refused();count+=n;buf.flip();hash.update(buf);}
                buf.clear();buf.limit(1);if(in.read(buf)!=-1)throw refused();
            }
            if(!hex(hash.digest()).equals(fields[2])||!before.equals(stamp(file,false)))throw refused();
            stamps.put(name,before);hashes.put(name,fields[2]);expectedFiles.add(file);
            if(name.startsWith("databases/"))physical.add(name);
            for(Path p=file.getParent();!p.equals(root);p=p.getParent())expectedDirs.add(p);
        }
        if(!required.isEmpty())throw refused();
        // The transferred protected layout must enumerate precisely the
        // physical file set in the manifest, not just a subset of it.
        Path layoutPath=root.resolve("native-intent/layout-"+r);
        if(stamps.get("native-intent/layout-"+r).size()>65536)throw refused();
        byte[] layoutBytes;
        try(var in=Files.newInputStream(layoutPath,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){
            layoutBytes=in.readNBytes(65537);
        }
        if(layoutBytes.length!=stamps.get("native-intent/layout-"+r).size())throw refused();
        String[] layoutLines=new String(layoutBytes,StandardCharsets.UTF_8).split("\n",-1);
        if(layoutLines.length<2||!layoutLines[0].equals("paper.dataset.local-physical-layout.v1")||
           !layoutLines[layoutLines.length-1].isEmpty())throw refused();
        var layoutFiles=new java.util.TreeSet<String>();
        for(int i=1;i<layoutLines.length-1;i++){
            String[] fields=layoutLines[i].split(" ",-1);
            if(fields.length!=2||!fields[0].matches(ds+"(Acl|Mirror)?/(Data-0001/)?([A-Za-z0-9_-]{1,64}\\.[A-Za-z0-9]{1,8})?"))throw refused();
            if(!fields[0].endsWith("/")&&!layoutFiles.add("databases/"+fields[0]))throw refused();
        }
        if(!physical.equals(layoutFiles))throw refused();
        // A self-consistent file list is not sufficient: bind the copied
        // configuration, layout, generation and local event chain together.
        String journal="native-intent/";
        byte[] registration=readBound(root,journal+"registered-"+r,4096,stamps,hashes);
        byte[] event=readBound(root,journal+"event-"+r,4096,stamps,hashes);
        byte[] seal=readBound(root,journal+"sealed-"+r,4096,stamps,hashes);
        byte[] generation=readBound(root,journal+"generation",128,stamps,hashes);
        if(!java.util.Arrays.equals(generation,(scope[1]+"\n"+scope[2]+"\n").getBytes(StandardCharsets.UTF_8))||
           !hashes.get("configuration/"+ds+".ttl").equals(hashes.get(journal+"configuration-"+r))||
           !hashes.get(journal+"dataset-"+ds).equals(hashes.get(journal+"reservation-"+r)))throw refused();
        String expectedRegistration="[1,\"paper.dataset.local-registration.v1\",\""+scope[1]+"\",\""+
            scope[2]+"\",\""+ds+"\",\""+r+"\",\""+scope[5]+"\",\""+scope[6]+"\",\""+
            hashes.get("configuration/"+ds+".ttl")+"\",\""+hashes.get(journal+"layout-"+r)+"\"]";
        if(!java.util.Arrays.equals(registration,expectedRegistration.getBytes(StandardCharsets.UTF_8)))throw refused();
        String[] e=new String(event,StandardCharsets.UTF_8).split(",",-1);
        String[] z=new String(seal,StandardCharsets.UTF_8).split(",",-1);
        if(e.length!=12||z.length!=4||!e[11].equals("\""+hex(digest().digest(registration))+"\"]")||
           !z[2].equals("\""+hex(digest().digest(event))+"\""))throw refused();
        // Exact scoped inventory: no hidden data, extra files or symlink dirs.
        try(var paths=Files.walk(root,5)){
            var iter=paths.iterator();int seen=0;
            while(iter.hasNext()){
                deadline(end);Path p=iter.next();if(++seen>MAX_FILES+32)throw refused();
                if(expectedDirs.remove(p)){
                    boundary(rootStamp,stamp(p,true));
                    if(!Files.getPosixFilePermissions(p,LinkOption.NOFOLLOW_LINKS).equals(PosixFilePermissions.fromString("rwx------")))throw refused();
                }else if(!expectedFiles.remove(p))throw refused();
            }
        }
        if(!expectedDirs.isEmpty()||!expectedFiles.isEmpty()||!ms.equals(stamp(manifest,false)))throw refused();
        for(var entry:stamps.entrySet()){
            deadline(end);if(!entry.getValue().equals(stamp(root.resolve(entry.getKey()),false)))throw refused();
        }
        if(!ms.equals(stamp(manifest,false))||!rootStamp.equals(stamp(root,true)))throw refused();
        deadline(end);
        System.out.println("PAPER_SCOPED_SNAPSHOT_VERIFIED "+expectedHash);
    }
    private static byte[] readBound(Path root,String name,int max,Map<String,Stamp> stamps,Map<String,String> hashes)throws IOException{
        Stamp expected=stamps.get(name);
        if(expected==null||expected.size()<1||expected.size()>max)throw refused();
        Path file=root.resolve(name);
        if(!expected.equals(stamp(file,false)))throw refused();
        byte[] raw;
        try(var in=Files.newInputStream(file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS)){
            raw=in.readNBytes(max+1);
        }
        if(raw.length!=expected.size()||!expected.equals(stamp(file,false))||
           !hex(digest().digest(raw)).equals(hashes.get(name)))throw refused();
        return raw;
    }
    public static void main(String[] args){
        try{if(args.length!=2)throw refused();verify(args[0],args[1]);}
        catch(Exception ex){System.err.println("Scoped snapshot readback refused");System.exit(64);}
    }

}
