// Pod data shaped like what ActivityPods stores: an actor, LDP containers, notes with nested blank nodes (location ->
// geo, attachment -> icon -> size), language-tagged and accented literals, ActivityPub collections, WebACL
// authorizations in the http://semapps.org/webacl graph and cached remote data in the http://semapps.org/mirror graph.
export const WEBACL_GRAPH = 'http://semapps.org/webacl';
export const MIRROR_GRAPH = 'http://semapps.org/mirror';

export const PREFIXES = `PREFIX ldp: <http://www.w3.org/ns/ldp#>
PREFIX as: <https://www.w3.org/ns/activitystreams#>
PREFIX dc: <http://purl.org/dc/terms/>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
PREFIX acl: <http://www.w3.org/ns/auth/acl#>
PREFIX foaf: <http://xmlns.com/foaf/0.1/>
PREFIX vcard: <http://www.w3.org/2006/vcard/ns#>
PREFIX semapps: <http://semapps.org/ns/core#>
`;

export const podBase = name => `http://localhost:3000/${name}`;
const PLACES = ['Café de Flore', 'Crème brûlée corner', 'Plain place', 'Élysée gardens', 'Harbour cafe'];
const COORDS = [
  [48.8541, 2.3326],
  [48.8566, 2.3522],
  [45.764, 4.8357],
  [48.8698, 2.3075],
  [51.5072, -0.1276]
];

// Deterministic, unique dates so that ORDER BY results are comparable between stores
const date = i => new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString();

export const notesCount = 60;

export const podData = name => {
  const b = podBase(name);
  const notes = [];
  for (let i = 0; i < notesCount; i++) {
    const uri = `<${b}/data/as/note/${i}>`;
    const place = PLACES[i % PLACES.length];
    const [lat, lon] = COORDS[i % COORDS.length];
    notes.push(`${uri} a as:Note ;
      as:attributedTo <${b}> ;
      as:content "Note ${i}: rendez-vous at ${place}, ${i % 3 === 0 ? 'cafe' : 'tea'} time"@fr ;
      as:name "Note ${i}" ;
      as:published "${date(i)}"^^xsd:dateTime ;
      dc:created "${date(i)}"^^xsd:dateTime ;
      dc:modified "${date(i)}"^^xsd:dateTime ;
      dc:creator <${b}> ;
      as:to <https://www.w3.org/ns/activitystreams#Public> ;
      as:tag <${b}/data/tags/${i % 7}> ;
      ${i % 4 === 0 ? 'semapps:draft true ;' : ''}
      as:location [ a as:Place ; as:name "${place}" ;
        vcard:hasGeo [ vcard:latitude "${lat}"^^xsd:decimal ; vcard:longitude "${lon}"^^xsd:decimal ] ] ;
      as:attachment [ a as:Image ; as:url <${b}/files/${i}.png> ;
        as:icon [ a as:Image ; as:mediaType "image/png" ; as:size [ as:width ${64 + i} ; as:height ${48 + i} ] ] ] .
    <${b}/data/as/note> ldp:contains ${uri} .
    <${b}/outbox> as:items ${uri} .`);
  }
  const defaultGraph = `<${b}> a as:Person, foaf:Person ;
      as:preferredUsername "${name}" ;
      as:name "User ${name}"@en, "Utilisateur ${name}"@fr ;
      as:inbox <${b}/inbox> ;
      as:outbox <${b}/outbox> .
    <${b}/data/as/note> a ldp:Container, ldp:BasicContainer .
    <${b}/outbox> a as:OrderedCollection, as:Collection ;
      as:summary "Outbox" ;
      semapps:dereferenceItems false ;
      semapps:itemsPerPage 10 ;
      semapps:sortPredicate as:published ;
      semapps:sortOrder semapps:DescOrder .
    ${notes.join('\n')}`;
  const acl = [];
  for (let i = 0; i < notesCount; i += 3) {
    acl.push(`<${b}/_acl/data/as/note/${i}#Read> a acl:Authorization ;
      acl:accessTo <${b}/data/as/note/${i}> ;
      acl:mode acl:Read ;
      ${i % 2 === 0 ? 'acl:agentClass foaf:Agent' : `acl:agent <http://remote.example/users/u${i}>`} .
    <${b}/_acl/data/as/note/${i}#Control> a acl:Authorization ;
      acl:accessTo <${b}/data/as/note/${i}> ;
      acl:mode acl:Read, acl:Write, acl:Control ;
      acl:agent <${b}> .`);
  }
  acl.push(`<${b}/_acl/data/as/note#ReadDefault> a acl:Authorization ;
      acl:default <${b}/data/as/note> ; acl:mode acl:Read ; acl:agent <${b}> .`);
  const mirror = [];
  for (let i = 0; i < 10; i++) {
    mirror.push(`<http://remote.example/notes/${i}> a as:Note ;
      as:content "Remote note ${i}" ; as:published "${date(1000 + i)}"^^xsd:dateTime ;
      as:attributedTo <http://remote.example/users/u${i}> .`);
  }
  return `${PREFIXES}
  INSERT DATA {
    ${defaultGraph}
    GRAPH <${WEBACL_GRAPH}> { ${acl.join('\n')} }
    GRAPH <${MIRROR_GRAPH}> { ${mirror.join('\n')} }
  }`;
};
