import { app, errorHandler } from 'mu';
import bodyParser from 'body-parser';

import { ADMIN_ROLES, ALLOWED_DELTA_SIZE, GRAPH_SCOPES, LOG_INCOMING_DELTA, MALICIOUS_RESULT } from './config';
import { findQuarantinedFile, sessionHasRole } from './lib/queries';
import { existsSync } from 'node:fs';
import { physicalFileToPath, quarantineMaliciousFiles, quarantinedPathOf } from './lib/quarantine';

const STIX_RESULT = 'http://docs.oasis-open.org/cti/ns/stix#result';

// All work is done one after the other, so a file is never handled by two
// runs at the same time (e.g. a delta arriving during a catch-up).
let queue = Promise.resolve();
function enqueue (task) {
  const result = queue.then(task);
  queue = result.catch(() => {});
  return result;
}

const ALL_SCOPES = GRAPH_SCOPES.map(({ scope }) => scope);

/**
 * Collects the malware-analyses that got a malicious result according to a
 * delta message, grouped by the scope of the graph they were written to.
 * Results in a graph without a scope are left out.
 *
 * @returns {Array} One { scope, analysisUris } per scope that has results.
 */
function maliciousAnalysesFromDelta (delta) {
  const analysisUrisByScope = new Map();
  for (const changeset of Array.isArray(delta) ? delta : []) {
    for (const triple of changeset.inserts || []) {
      const graphScope = GRAPH_SCOPES.find(({ graph }) => graph === triple.graph?.value);
      if (
        graphScope &&
        triple.predicate?.value === STIX_RESULT &&
        triple.object?.value === MALICIOUS_RESULT &&
        triple.subject?.type === 'uri'
      ) {
        if (!analysisUrisByScope.has(graphScope.scope)) {
          analysisUrisByScope.set(graphScope.scope, new Set());
        }
        analysisUrisByScope.get(graphScope.scope).add(triple.subject.value);
      }
    }
  }
  return [...analysisUrisByScope].map(([scope, analysisUris]) => ({ scope, analysisUris: [...analysisUris] }));
}

app.post('/delta', bodyParser.json({ limit: ALLOWED_DELTA_SIZE }), async (req, res) => {
  res.status(202).end();
  if (LOG_INCOMING_DELTA) {
    console.log(`Receiving delta : ${JSON.stringify(req.body)}`);
  }
  // The delta only tells which malware-analyses to look at and in which
  // graphs. Whether a file is quarantined is decided by the database.
  const analysesPerScope = maliciousAnalysesFromDelta(req.body);
  if (!analysesPerScope.length) {
    return;
  }
  try {
    await enqueue(() => quarantineMaliciousFiles(analysesPerScope));
  } catch (e) {
    console.error('Failed to handle delta. The files will be picked up by the next catch-up.');
    console.error(e);
  }
});

app.post('/catch-up', async (req, res, next) => {
  try {
    const counts = await enqueue(() => quarantineMaliciousFiles());
    return res.status(200).send({ data: { attributes: counts } });
  } catch (e) {
    console.error(e);
    const error = new Error(e.message || 'Something went wrong during the catch-up.');
    error.status = 500;
    return next(error);
  }
});

/**
 * Downloads the original of a quarantined file, by the uuid of the file.
 * Only for logged-in users with an admin role: this is the malware itself.
 */
app.get('/quarantined-files/:id/download', async (req, res, next) => {
  try {
    const sessionUri = req.get('mu-session-id');
    if (!sessionUri) {
      return res.status(401).send({ errors: [{ title: 'Not logged in.' }] });
    }
    if (!(await sessionHasRole(sessionUri, ADMIN_ROLES))) {
      return res.status(403).send({ errors: [{ title: 'Only admins may download quarantined files.' }] });
    }

    let file = null;
    for (const scope of ALL_SCOPES) {
      file = file || await findQuarantinedFile(req.params.id, scope);
    }
    const quarantinedPath = file && quarantinedPathOf(physicalFileToPath(file.physicalFile));
    if (!file || !existsSync(quarantinedPath)) {
      return res.status(404).send({ errors: [{ title: 'No quarantined file with this id.' }] });
    }

    console.log(`Quarantined file ${quarantinedPath} downloaded by session <${sessionUri}>`);
    // Never let a browser open or interpret this file.
    res.set('Content-Type', 'application/octet-stream');
    res.set('X-Content-Type-Options', 'nosniff');
    return res.download(quarantinedPath, file.name || req.params.id);
  } catch (e) {
    return next(e);
  }
});

app.use(errorHandler);
