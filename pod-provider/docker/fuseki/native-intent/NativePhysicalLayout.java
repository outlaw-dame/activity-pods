package org.activitypods.paper.storage;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Local initial TDB2 file-layout fence for the pinned rehearsal image only.
 * The required components follow Jena 3.17 DatabaseOps, TDB2StorageBuilder,
 * StoreParamsConst, BPlusTreeFactory and Names. No approved compaction,
 * filesystem relocation, file replacement or alternate store layout here.
 * This does NOT attest content integrity, independent lineage or power loss.
 */
final class NativePhysicalLayout {
    private static final Set<String> REQUIRED = required();
    private static final int MAX_ENTRIES = 128;

    private NativePhysicalLayout() {}
    private static IOException refused() { return new IOException("Native physical layout refused"); }
    private static Set<String> required() {
        var result = new TreeSet<String>();
        result.add("journal.jrnl");
        result.add("tdb.lock");
        for (String base : new String[]{"SPO","POS","OSP","GSPO","GPOS","GOSP","POSG","OSPG","SPOG",
                                       "GPU","nodes","prefixes"}) {
            for (String ext : new String[]{"bpt","idn","dat"}) result.add(base+"."+ext);
        }
        for (String base : new String[]{"nodes","prefixes"}) {
            result.add(base+"-data.obj");
            result.add(base+"-data.bdf");
        }
        return Set.copyOf(result);
    }
    private record Identity(long device,long inode,long links,int uid,int mode) {}
    private static Identity identity(Path p,boolean directory) throws IOException {
        var a=Files.readAttributes(p,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if (directory ? !a.isDirectory() : !a.isRegularFile()) throw refused();
        if (!p.toRealPath().equals(p) || a.fileKey()==null) throw refused();
        Map<String,Object> attrs=Files.readAttributes(p,"unix:dev,ino,nlink,uid,mode",LinkOption.NOFOLLOW_LINKS);
        var id=new Identity(((Number)attrs.get("dev")).longValue(),((Number)attrs.get("ino")).longValue(),
            ((Number)attrs.get("nlink")).longValue(),((Number)attrs.get("uid")).intValue(),
            ((Number)attrs.get("mode")).intValue());
        if (id.inode()<=0 || (id.mode()&0022)!=0 || (!directory&&id.links()!=1)) throw refused();
        return id;
    }
    private static void sameBoundary(Identity root,Identity item) throws IOException {
        if(root.device()!=item.device() || root.uid()!=item.uid()) throw refused();
    }
    private static String line(Identity id) { return id.device()+":"+id.inode()+":"+id.uid()+":"+id.mode(); }
    private static void force(Path file,Identity before) throws IOException {
        // Linux filesystem force, no content writes through this channel.
        // The separate channel is not a proof of every Jena mmap/cache write.
        try (var ch=FileChannel.open(file,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS)) {
            ch.force(true);
        }
        if (!before.equals(identity(file,false))) throw refused();
    }
    static byte[] capture(Set<String> locations,boolean sync) throws IOException {
        if (locations.size()<2||locations.size()>3) throw refused();
        var entries=new TreeMap<String,String>();
        for(String location:new TreeSet<>(locations)){
            Path root=Path.of(location);
            if(!root.getParent().equals(Path.of("/fuseki/databases")) ||
                !root.getFileName().toString().matches("claimtest-[a-z0-9]{8,24}(Acl|Mirror)?")) throw refused();
            String prefix=root.getFileName().toString()+"/";
            var rootId=identity(root,true);
            sameBoundary(identity(root.getParent(),true),rootId);
            sameBoundary(identity(Path.of("/fuseki/native-intent"),true),rootId);
            if(!Files.getOwner(root,LinkOption.NOFOLLOW_LINKS).equals(
                Files.getOwner(Path.of("/fuseki/native-intent"),LinkOption.NOFOLLOW_LINKS)))throw refused();
            entries.put(prefix,line(rootId));
            Path generation=root.resolve("Data-0001");
            var generationId=identity(generation,true);sameBoundary(rootId,generationId);
            entries.put(prefix+"Data-0001/",line(generationId));
            int count=0;
            try(var paths=Files.newDirectoryStream(root)){
                for(Path p:paths){
                    if(++count>MAX_ENTRIES)throw refused();
                    String name=p.getFileName().toString();
                    if(name.equals("Data-0001"))continue;
                    // No other generation, backup, redirected path or unreviewed directory.
                    if(!name.matches("tdb\\.(lock|cfg)"))throw refused();
                    var id=identity(p,false);sameBoundary(rootId,id);
                    if(sync)force(p,id);
                    entries.put(prefix+name,line(id));
                }
            }
            if(!entries.containsKey(prefix+"tdb.lock"))throw refused();
            var seen=new TreeSet<String>();
            try(var paths=Files.newDirectoryStream(generation)){
                for(Path p:paths){
                    if(++count>MAX_ENTRIES)throw refused();
                    String name=p.getFileName().toString();
                    if(!name.matches("[A-Za-z0-9_-]{1,64}\\.[A-Za-z0-9]{1,8}")||!seen.add(name))throw refused();
                    var id=identity(p,false);sameBoundary(rootId,id);
                    // B+tree state and initialized root index blocks cannot
                    // be empty. Mutable journal/node-data files can be.
                    if (REQUIRED.contains(name) && (name.endsWith(".bpt") || name.endsWith(".idn") || name.endsWith(".dat")) && Files.size(p)==0) throw refused();
                    if(sync)force(p,id);
                    entries.put(prefix+"Data-0001/"+name,line(id));
                }
            }
            if(!seen.containsAll(REQUIRED))throw refused();
            if(sync){
                NativeClaimGate.syncDirectory(generation);
                NativeClaimGate.syncDirectory(root);
                NativeClaimGate.syncDirectory(root.getParent());
            }
            if(!generationId.equals(identity(generation,true))||!rootId.equals(identity(root,true)))throw refused();
        }
        StringBuilder out=new StringBuilder("paper.dataset.local-physical-layout.v1\n");
        entries.forEach((k,v)->out.append(k).append(' ').append(v).append('\n'));
        byte[] raw=out.toString().getBytes(StandardCharsets.UTF_8);
        if(raw.length>65536)throw refused();
        return raw;
    }
}
