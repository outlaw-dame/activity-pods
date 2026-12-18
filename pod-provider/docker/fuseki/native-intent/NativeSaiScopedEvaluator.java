package org.activitypods.paper.storage;

import java.util.Set;
import org.apache.jena.graph.Node;
import org.apache.jena.graph.Triple;
import org.apache.jena.permissions.SecurityEvaluator.Action;
import org.apache.jena.query.Dataset;
import org.apache.jena.rdf.model.Model;
import org.apache.shiro.subject.Subject;
import org.semapps.jena.permissions.ShiroEvaluator;

/** Read-only extension of the existing WebACL evaluator; ordinary WebACL
 * behavior is delegated unchanged. A distinct principal is never impersonated
 * as admin. Only a synchronous request admitted by the fixed query gate may
 * read the ordinary secured model, never the ACL model or any mutation. */
public final class NativeSaiScopedEvaluator extends ShiroEvaluator {
    public NativeSaiScopedEvaluator(Model model,Model acl,Dataset dataset){super(model,acl,dataset);}
    private static boolean reader(Object principal){
        return principal instanceof Subject subject &&
            "hosted-native-sai-reader".equals(subject.getPrincipal());
    }
    private static boolean read(Object principal,Action action,Node graph){
        return action==Action.Read && graph!=null && graph.isURI() &&
            "http://semapps.org/securedModel".equals(graph.getURI()) &&
            NativeSaiReadFilter.isAdmitted(principal);
    }
    private static boolean read(Object principal,Set<Action> actions,Node graph){
        return actions!=null && actions.equals(Set.of(Action.Read)) &&
            read(principal,Action.Read,graph);
    }
    @Override public boolean evaluate(Object p,Action a,Node g,Triple t){
        return reader(p)?read(p,a,g):super.evaluate(p,a,g,t);
    }
    @Override public boolean evaluate(Object p,Set<Action> a,Node g,Triple t){
        return reader(p)?read(p,a,g):super.evaluate(p,a,g,t);
    }
    @Override public boolean evaluateAny(Object p,Set<Action> a,Node g,Triple t){
        return reader(p)?read(p,a,g):super.evaluateAny(p,a,g,t);
    }
    @Override public boolean evaluate(Object p,Set<Action> a,Node g){
        return reader(p)?read(p,a,g):super.evaluate(p,a,g);
    }
    @Override public boolean evaluate(Object p,Action a,Node g){
        return reader(p)?read(p,a,g):super.evaluate(p,a,g);
    }
    @Override public boolean evaluateAny(Object p,Set<Action> a,Node g){
        return reader(p)?read(p,a,g):super.evaluateAny(p,a,g);
    }
    @Override public boolean evaluateUpdate(Object p,Node g,Triple from,Triple to){
        return !reader(p)&&super.evaluateUpdate(p,g,from,to);
    }
}
