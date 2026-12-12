/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// ActivityPods restricted replacement, based on the Jena 3.17 ActionDatasets
// API at b7771659567e75cb6fcbc8666bad5250a78ac22e. Candidate image only.
package org.apache.jena.fuseki.mgt;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Semaphore;
import org.activitypods.paper.storage.NativeClaimGate;
import org.apache.jena.atlas.json.JsonBuilder;
import org.apache.jena.atlas.json.JsonValue;
import org.apache.jena.fuseki.build.DatasetDescriptionMap;
import org.apache.jena.fuseki.build.FusekiConfig;
import org.apache.jena.fuseki.ctl.ActionContainerItem;
import org.apache.jena.fuseki.ctl.JsonDescription;
import org.apache.jena.fuseki.server.DataAccessPoint;
import org.apache.jena.fuseki.server.FusekiVocab;
import org.apache.jena.fuseki.servlets.ActionLib;
import org.apache.jena.fuseki.servlets.HttpAction;
import org.apache.jena.fuseki.servlets.ServletOps;
import org.apache.jena.fuseki.webapp.FusekiWebapp;
import org.apache.jena.fuseki.webapp.SystemState;
import org.apache.jena.query.Dataset;
import org.apache.jena.query.ReadWrite;
import org.apache.jena.rdf.model.Model;
import org.apache.jena.rdf.model.ModelFactory;
import org.apache.jena.rdf.model.RDFNode;
import org.apache.jena.rdf.model.Statement;
import org.apache.jena.riot.Lang;
import org.apache.jena.riot.RDFDataMgr;
import org.apache.jena.sparql.core.assembler.AssemblerUtils;

/**
 * Only an exact authorized create and exact item observation are available.
 * Emits a protected local event after system commit and forced registration.
 * This is NOT independent TDB2 physical commit evidence.
 * A successful HTTP response is never account completion evidence.
 */
public class ActionDatasets extends ActionContainerItem {
    private static final Dataset SYSTEM = SystemState.getDataset();
    private static final Path DATABASES = Path.of("/fuseki/databases");
    private static final Path CONFIG = Path.of("/fuseki/configuration");
    private static final Semaphore CREATION_SLOTS = new Semaphore(4);

    public ActionDatasets() {
        super();
        NativeClaimGate.instance();
    }
    private static void deny() { ServletOps.error(403, "Native dataset request refused"); }
    @Override public void validate(HttpAction action) {
        try {
            NativeClaimGate.assertProvisioner(action.getRequest());
            String method = action.getRequest().getMethod();
            String path = action.getRequest().getRequestURI();
            if (action.getRequest().getQueryString() != null ||
                !("POST".equals(method) && "/$/datasets".equals(path) ||
                  "GET".equals(method) && path.matches("/\\$/datasets/claimtest-[a-z0-9]{8,24}")))
                deny();
        } catch (IOException ex) { deny(); }
    }
    @Override protected JsonValue execGetContainer(HttpAction action) { deny(); return null; }
    @Override protected JsonValue execPostItem(HttpAction action) { deny(); return null; }
    @Override protected void execDeleteItem(HttpAction action) { deny(); }

    @Override protected JsonValue execGetItem(HttpAction action) {
        try {
            NativeClaimGate.assertProvisioner(action.getRequest());
            NativeClaimGate.assertStorageScope(action.getRequest());
            NativeClaimGate.tagResponse(action.getResponse());
        } catch (IOException ex) { deny(); return null; }
        String item = getItemDatasetName(action);
        if (item == null || action.getRequest().getQueryString() != null ||
            !action.getRequest().getRequestURI().matches("/\\$/datasets/claimtest-[a-z0-9]{8,24}") ||
            !action.getRequest().getRequestURI().equals("/$/datasets" + DataAccessPoint.canonical(item)))
            { deny(); return null; }
        DataAccessPoint dap = getItemDataAccessPoint(action,item);
        if (dap == null) ServletOps.errorNotFound("Dataset not found");
        JsonBuilder builder = new JsonBuilder();
        JsonDescription.describe(builder,dap);
        return builder.build();
    }
    private static void absent(Path path) throws IOException {
        if (!path.getParent().toRealPath().equals(path.getParent()) ||
            !Files.notExists(path,LinkOption.NOFOLLOW_LINKS)) throw new IOException("Preexisting storage");
    }

    @Override protected JsonValue execPostContainer(HttpAction action) {
        if (!CREATION_SLOTS.tryAcquire()) { ServletOps.error(503,"Native creation busy"); return null; }
        try { return create(action); }
        finally { CREATION_SLOTS.release(); }
    }

    private JsonValue create(HttpAction action) {
        NativeClaimGate.Prepared prepared;
        try { prepared = NativeClaimGate.instance().admit(action.getRequest()); }
        catch (IOException ex) { deny(); return null; }
        NativeClaimGate.tagResponse(action.getResponse());
        var intent = prepared.intent();
        String name = intent.dataset();
        String datasetPath = "/" + name;
        boolean committed = false, activated = false;
        DataAccessPoint published = null;
        Model model = null;
        SYSTEM.begin(ReadWrite.WRITE);
        try {
            NativeClaimGate.assertLive(intent);
            if (!DATABASES.equals(FusekiWebapp.dirDatabases) || !CONFIG.equals(FusekiWebapp.dirConfiguration) ||
                action.getDataAccessPointRegistry().isRegistered(datasetPath) ||
                !FusekiWebapp.existingConfigurationFile(datasetPath).isEmpty())
                throw new IOException("Preexisting dataset");
            Path config = CONFIG.resolve(name+".ttl");
            Path data = DATABASES.resolve(name), acl = DATABASES.resolve(name+"Acl"), mirror = DATABASES.resolve(name+"Mirror");
            absent(config); absent(data); absent(acl); absent(mirror);

            model = ModelFactory.createDefaultModel();
            RDFDataMgr.read(model,new ByteArrayInputStream(prepared.assembler()),ActionLib.wholeRequestURL(action.getRequest()),Lang.TURTLE);
            var services = model.listStatements(null,FusekiVocab.pServiceName,(RDFNode)null).toList();
            if (services.size() != 1) throw new IOException("Wrong service scope");
            Statement statement = services.get(0);
            if (!statement.getObject().isLiteral() ||
                !name.equals(statement.getObject().asLiteral().getLexicalForm()))
                throw new IOException("Wrong service name");
            var locations = model.listObjectsOfProperty(model.createProperty("http://jena.apache.org/2016/tdb#location")).toList();
            Set<String> actual = new HashSet<>();
            for (RDFNode node : locations) {
                if (!node.isLiteral() || !actual.add(node.asLiteral().getLexicalForm()))
                    throw new IOException("Wrong location");
            }
            if (!actual.equals(Set.of(data.toString(),acl.toString())) &&
                !actual.equals(Set.of(data.toString(),acl.toString(),mirror.toString())))
                throw new IOException("Wrong storage scope");

            // In the single-claim rehearsal only, select the restricted evaluator
            // for both secured models after validating the original signed input.
            // The serialized actual configuration is independently journal-bound.
            if (name.equals(System.getenv("PAPER_NATIVE_SAI_READ_DATASET"))) {
                var evaluatorClass=model.createProperty("http://apache.org/jena/permissions/Assembler#evaluatorClass");
                var evaluators=model.listStatements(null,evaluatorClass,(RDFNode)null).toList();
                if(evaluators.size()!=2)throw new IOException("Wrong evaluator scope");
                for(Statement evaluator:evaluators){
                    if(!evaluator.getObject().isLiteral() || !"org.semapps.jena.permissions.ShiroEvaluator".equals(evaluator.getString()))
                        throw new IOException("Wrong evaluator class");
                    evaluator.changeObject("org.activitypods.paper.storage.NativeSaiScopedEvaluator");
                }
            }
            // Parse and validate the exact pinned assembler before invoking
            // registered assemblers. The physical dirs must not already exist.
            AssemblerUtils.addRegistered(model);
            NativeClaimGate.assertLive(intent);
            DataAccessPoint dap = FusekiConfig.buildDataAccessPoint(statement.getSubject(),new DatasetDescriptionMap());
            if (!datasetPath.equals(dap.getName())) throw new IOException("Wrong service name");
            for (String location : actual) {
                Path dir = Path.of(location);
                if (!Files.isDirectory(dir,LinkOption.NOFOLLOW_LINKS) || !dir.toRealPath().equals(dir))
                    throw new IOException("Physical path unavailable");
            }
            // Do not publish the configuration until the assembler has
            // actually built its physical directories. This is NOT proof
            // of full TDB2 durability and must not be treated as such.
            ByteArrayOutputStream serialized = new ByteArrayOutputStream();
            RDFDataMgr.write(serialized,model,Lang.TURTLE);
            byte[] configBytes=serialized.toByteArray();
            NativeClaimGate.instance().markPhysicalLayout(intent,configBytes);
            NativeClaimGate.publishConfiguration(intent,config,configBytes);
            dap.getDataService().setEndpointProcessors(action.getOperationRegistry());
            NativeClaimGate.assertLive(intent);
            // Keep the registered endpoint offline until the protected local
            // layout and registration acknowledgement are both durable.
            dap.getDataService().goOffline();
            action.getDataAccessPointRegistry().register(dap);
            published=dap;
            SYSTEM.commit();
            committed = true;
            NativeClaimGate.instance().markRegistered(intent,config);
            NativeClaimGate.instance().markCreationEvent(prepared,config);
            NativeClaimGate.assertLive(intent);
            dap.getDataService().goActive();
            activated=true;
            action.getResponse().setContentType("text/plain");
            ServletOps.success(action);
        } catch (IOException ex) {
            // The durable intent is burned. Never delete/adopt a physical
            // directory or retry an uncertain mutation. Operator recovery
            // is required even if no configuration was published.
            deny();
        } finally {
            if (!activated && published!=null) published.getDataService().goOffline();
            try { if (!committed) SYSTEM.abort(); }
            finally {
                try { SYSTEM.end(); }
                finally { if (model!=null) model.close(); }
            }
        }
        return null;
    }
}
