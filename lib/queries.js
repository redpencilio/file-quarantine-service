import { query, update, sparqlEscapeDateTime, sparqlEscapeString, sparqlEscapeUri } from 'mu';
import { MALICIOUS_RESULT } from '../config';


const PREFIXES = `
PREFIX stix: <http://docs.oasis-open.org/cti/ns/stix#>
PREFIX nie: <http://www.semanticdesktop.org/ontologies/2007/01/19/nie#>
PREFIX ext: <http://mu.semte.ch/vocabularies/ext/>
`;

/**
 * Finds the files that have a malicious malware-analysis in the database
 * and are not marked as quarantined yet.
 *
 * @param {Object} options
 * @param {String} options.scope - Scope to send the query with.
 * @param {Array} [options.analysisUris] - Only consider these
 *                                         malware-analyses.
 * @returns {Array} Objects with properties:
 *          .file - IRI of the logical file.
 *          .physicalFile - IRI of the physical file (share://...).
 */
async function findFilesToQuarantine ({ scope, analysisUris }) {
  const analysisValues = analysisUris
    ? `VALUES ?analysis { ${analysisUris.map(sparqlEscapeUri).join(' ')} }`
    : '';
  const response = await query(`
    ${PREFIXES}
    SELECT DISTINCT ?file ?physicalFile
    WHERE {
      ${analysisValues}
      ?analysis a stix:MalwareAnalysis ;
        stix:result ?result ;
        stix:sample_ref ?file .
      FILTER (STR(?result) = ${sparqlEscapeString(MALICIOUS_RESULT)})
      ?physicalFile nie:dataSource ?file .
      FILTER NOT EXISTS {
        ?physicalFile ext:quarantinedAt ?quarantinedAt .
      }
    }
  `, { scope });
  return response.results.bindings.map((binding) => ({
    file: binding.file.value,
    physicalFile: binding.physicalFile.value,
  }));
}

/**
 * Marks a physical file as quarantined. The authorization layer writes the
 * mark to the graph the scope may write it to.
 */
async function markAsQuarantined (physicalFileUri, date, scope) {
  await update(`
    ${PREFIXES}
    INSERT DATA {
      ${sparqlEscapeUri(physicalFileUri)} ext:quarantinedAt ${sparqlEscapeDateTime(date)} .
    }
  `, { scope });
}

/**
 * Finds a quarantined file by the uuid of its (logical) file.
 *
 * @returns {Object|null} Its .physicalFile IRI and upload .name, or null if
 *          the scope sees no quarantined file with this uuid.
 */
async function findQuarantinedFile (id, scope) {
  const response = await query(`
    ${PREFIXES}
    PREFIX mu: <http://mu.semte.ch/vocabularies/core/>
    PREFIX nfo: <http://www.semanticdesktop.org/ontologies/2007/03/22/nfo#>
    SELECT ?physicalFile ?name
    WHERE {
      ?file mu:uuid ${sparqlEscapeString(id)} .
      ?physicalFile nie:dataSource ?file ;
        ext:quarantinedAt ?quarantinedAt .
      OPTIONAL { ?file nfo:fileName ?name . }
    } LIMIT 1
  `, { scope });
  const [binding] = response.results.bindings;
  return binding ? { physicalFile: binding.physicalFile.value, name: binding.name?.value } : null;
}

/**
 * Tells whether the user of a session has one of the given roles. A role
 * the user is impersonating counts instead of their own.
 *
 * Sent with the rights of the user, not with a scope of this service.
 */
async function sessionHasRole (sessionUri, roleUris) {
  const response = await query(`
    PREFIX session: <http://mu.semte.ch/vocabularies/session/>
    PREFIX ext: <http://mu.semte.ch/vocabularies/ext/>
    PREFIX org: <http://www.w3.org/ns/org#>
    ASK {
      ${sparqlEscapeUri(sessionUri)} session:account ?account ;
        ext:sessionMembership / org:role ?ownRole .
      OPTIONAL { ${sparqlEscapeUri(sessionUri)} ext:impersonatedRole ?impersonatedRole . }
      BIND(COALESCE(?impersonatedRole, ?ownRole) AS ?role)
      FILTER (?role IN (${roleUris.map(sparqlEscapeUri).join(', ')}))
    }
  `);
  return response.boolean === true;
}

export {
  findFilesToQuarantine,
  findQuarantinedFile,
  markAsQuarantined,
  sessionHasRole,
};
