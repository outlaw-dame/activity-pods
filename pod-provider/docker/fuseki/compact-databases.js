// compact-databases.js -- run by compact-on-start.sh with the Nashorn engine (jjs) of the Fuseki image's JVM,
// while Fuseki is NOT running. Compacts each listed TDB2 database into a new Data-NNNN generation and records
// the outcome in a ledger, so the shell script deletes an old generation only after a verified compaction.
//
// Usage: jjs -cp fuseki-server.jar compact-databases.js -- <list-file> <ledger-file>
//   list-file   one database directory per line (the directory that holds Data-NNNN)
//   ledger-file appended: "START <db> <oldGen>" before, "DONE <db> <oldGen> <newGen> <before> <after>" after,
//               "FAIL <db> <oldGen> <message>" when compaction throws.
/* global Java, java, arguments -- Nashorn (jjs) globals: Java interop and the script's command-line arguments */
var DatabaseMgr = Java.type('org.apache.jena.tdb2.DatabaseMgr');
var TDBInternal = Java.type('org.apache.jena.tdb2.sys.TDBInternal');
var Txn = Java.type('org.apache.jena.system.Txn');
var Node = Java.type('org.apache.jena.graph.Node');
var Files = Java.type('java.nio.file.Files');
var Paths = Java.type('java.nio.file.Paths');
var StandardOpenOption = Java.type('java.nio.file.StandardOpenOption');
var Supplier = Java.type('java.util.function.Supplier');
var Pattern = Java.type('java.util.regex.Pattern');

var listFile = arguments[0];
var ledgerFile = arguments[1];
var genPattern = Pattern.compile('^Data-(\\d+)$');

function ledger(line) {
  // Written and forced line by line: the shell side must see START before the new generation can exist.
  var ch = Files.newBufferedWriter(Paths.get(ledgerFile), StandardOpenOption.CREATE, StandardOpenOption.APPEND);
  ch.write(line + '\n');
  ch.close();
}

function newestGeneration(dir) {
  var best = null,
    bestN = -1;
  var entries = new java.io.File(dir).listFiles();
  if (entries === null) return null;
  for (var i = 0; i < entries.length; i++) {
    var m = genPattern.matcher(entries[i].getName());
    if (entries[i].isDirectory() && m.matches()) {
      var n = parseInt(m.group(1), 10);
      if (n > bestN) {
        bestN = n;
        best = entries[i].getName();
      }
    }
  }
  return best;
}

// All quads: default graph triples plus every named graph, counted inside one read transaction.
function countQuads(dsg) {
  return Txn.calculateRead(
    dsg,
    new Supplier({
      get: function () {
        var n = 0;
        var it = dsg.find(Node.ANY, Node.ANY, Node.ANY, Node.ANY);
        while (it.hasNext()) {
          it.next();
          n++;
        }
        var dit = dsg.getDefaultGraph().find(Node.ANY, Node.ANY, Node.ANY);
        var d = 0;
        while (dit.hasNext()) {
          dit.next();
          d++;
        }
        return n + ':' + d;
      }
    })
  );
}

var dbs = Files.readAllLines(Paths.get(listFile));
for (var i = 0; i < dbs.size(); i++) {
  var db = String(dbs.get(i)).trim();
  if (db === '') continue;
  var oldGen = newestGeneration(db);
  if (oldGen === null) {
    ledger('FAIL ' + db + ' none no-generation');
    continue;
  }
  var dsg = null;
  try {
    dsg = DatabaseMgr.connectDatasetGraph(db);
    var before = countQuads(dsg);
    ledger('START ' + db + ' ' + oldGen);
    DatabaseMgr.compact(dsg);
    var after = countQuads(dsg);
    ledger('DONE ' + db + ' ' + oldGen + ' ' + newestGeneration(db) + ' ' + before + ' ' + after);
  } catch (e) {
    ledger('FAIL ' + db + ' ' + oldGen + ' ' + String(e).replace(/\s+/g, '_').substring(0, 200));
  } finally {
    // Release this database's files now; otherwise every compacted database stays open until the JVM exits.
    if (dsg !== null) {
      try {
        TDBInternal.expel(dsg);
      } catch (e2) {
        // Already released; nothing else holds it.
      }
    }
  }
}
