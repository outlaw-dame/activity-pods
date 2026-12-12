package org.activitypods.paper.storage;

import java.io.ByteArrayInputStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ReadListener;
import javax.servlet.ServletException;
import javax.servlet.ServletInputStream;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletRequestWrapper;
import javax.servlet.http.HttpServletResponse;
import org.apache.shiro.SecurityUtils;

/** Single-claim disposable storage qualification; not a general SAI query API.
 * The operator pins the exact query digest, dataset, reservation and expiry
 * before storage launch. The independent reader cannot select another query.
 */
public final class NativeSaiReadFilter implements Filter {
    private static final int MAX_BODY=16384;
    private static final Semaphore SLOTS=new Semaphore(2);
    private record Admission(org.apache.shiro.subject.Subject subject,long expires) {}
    private static final ThreadLocal<Admission> ADMITTED=new ThreadLocal<>();
    static boolean isAdmitted(Object principal){
        Admission a=ADMITTED.get();
        return a!=null && a.subject()==principal && System.currentTimeMillis()/1000<a.expires();
    }
    private final String dataset,reservation;
    private final byte[] digest;
    private final long expires;
    private static IOException refused(){return new IOException("Native SAI read refused");}
    private static String env(String key){return System.getenv(key);}
    // Shiro may instantiate an INI-defined filter without Servlet FilterConfig.
    // Validate at construction rather than depending on an optional init call.
    public NativeSaiReadFilter() {
        try{
            dataset=env("PAPER_NATIVE_SAI_READ_DATASET");
            reservation=env("PAPER_NATIVE_SAI_READ_RESERVATION");
            String hex=env("PAPER_NATIVE_SAI_READ_QUERY_SHA256");
            expires=Long.parseLong(env("PAPER_NATIVE_SAI_READ_EXPIRES"));
            long now=System.currentTimeMillis()/1000;
            if(!dataset.matches("claimtest-[a-z0-9]{8,24}") ||
                !reservation.matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}") ||
                !hex.matches("[a-f0-9]{64}") || expires<=now || expires>now+600)throw refused();
            digest=HexFormat.of().parseHex(hex);
        }catch(Exception ex){throw new IllegalStateException("Native SAI read configuration refused");}
    }
    @Override public void init(FilterConfig config){}
    private void live() throws IOException {
        if(System.currentTimeMillis()/1000>=expires)throw refused();
    }
    private static String header(HttpServletRequest req,String name,boolean required) throws IOException {
        return NativeClaimGate.single(req,name,required);
    }
    private byte[] admit(HttpServletRequest req) throws Exception {
        live();
        if(!req.isSecure() || !"POST".equals(req.getMethod()) || !("/"+dataset+"/query").equals(req.getRequestURI()) ||
            req.getQueryString()!=null || !"application/sparql-query".equals(header(req,"Content-Type",true)) ||
            !"application/sparql-results+json".equals(header(req,"Accept",true)) ||
            !"system".equals(header(req,"X-SemappsUser",true)) ||
            !reservation.equals(header(req,"X-Paper-Reservation",true)) || header(req,"Transfer-Encoding",false)!=null)
            throw refused();
        String encoding=header(req,"Content-Encoding",false);
        if(encoding!=null && !"identity".equals(encoding))throw refused();
        NativeClaimGate.assertStorageScope(req);
        NativeClaimGate.instance().assertReadClaim(dataset,reservation);
        String length=header(req,"Content-Length",true);
        if(!length.matches("[1-9][0-9]{0,4}"))throw refused();
        int n=Integer.parseInt(length);
        if(n>MAX_BODY || req.getContentLengthLong()!=n)throw refused();
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(5);
        byte[] bytes=req.getInputStream().readNBytes(n+1);
        if(bytes.length!=n || System.nanoTime()-deadline>=0 ||
            !MessageDigest.isEqual(digest,MessageDigest.getInstance("SHA-256").digest(bytes)))throw refused();
        live();return bytes;
    }
    @Override public void doFilter(ServletRequest request,ServletResponse response,FilterChain chain)
        throws IOException,ServletException {
        if(!(request instanceof HttpServletRequest) || !(response instanceof HttpServletResponse))throw refused();
        HttpServletRequest req=(HttpServletRequest)request;HttpServletResponse res=(HttpServletResponse)response;
        var subject=SecurityUtils.getSubject();
        if(subject.isAuthenticated() && "admin".equals(subject.getPrincipal()) && subject.hasRole("claim-pod-data")){
            chain.doFilter(request,response);return;
        }
        if(!subject.isAuthenticated() || !"hosted-native-sai-reader".equals(subject.getPrincipal()) ||
            !subject.hasRole("native-sai-reader")){res.sendError(403);return;}
        if(!SLOTS.tryAcquire()){res.sendError(503);return;}
        try{
            byte[] bytes;
            try{bytes=admit(req);}catch(Exception ex){res.sendError(403);return;}
            NativeClaimGate.tagResponse(res);res.setHeader("Cache-Control","no-store");
            final ByteArrayInputStream source=new ByteArrayInputStream(bytes);
            final ServletInputStream stream=new ServletInputStream(){
                @Override public int read(){return source.read();}
                @Override public int read(byte[] b,int offset,int length){return source.read(b,offset,length);}
                @Override public boolean isFinished(){return source.available()==0;}
                @Override public boolean isReady(){return true;}
                @Override public void setReadListener(ReadListener listener){throw new IllegalStateException("Synchronous query only");}
            };
            HttpServletRequestWrapper replay=new HttpServletRequestWrapper(req){
                @Override public ServletInputStream getInputStream(){return stream;}
                @Override public BufferedReader getReader(){return new BufferedReader(new InputStreamReader(stream,StandardCharsets.UTF_8));}
            };
            if(ADMITTED.get()!=null){res.sendError(403);return;}
            ADMITTED.set(new Admission(subject,expires));
            try{chain.doFilter(replay,res);}finally{ADMITTED.remove();}
        }finally{SLOTS.release();}
    }
    @Override public void destroy(){}
}
