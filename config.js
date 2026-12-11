import { parseGraphScopes } from './lib/utils';

// Maximum body size accepted on POST /delta.
const ALLOWED_DELTA_SIZE = process.env.ALLOWED_DELTA_SIZE || '100mb';
// Log the body of each delta message that is received.
const LOG_INCOMING_DELTA = process.env.LOG_INCOMING_DELTA === 'true';

// The graphs files are stored in, each with the scope to send the queries
// for that graph with: comma-separated `graph=scope` pairs. The authorization
// config gives each scope access to its graph only, so the quarantine mark
// is written to the graph the file is in.
const GRAPH_SCOPES = parseGraphScopes(process.env.QUARANTINE_SCOPES);
if (!GRAPH_SCOPES.length) {
  throw new Error('QUARANTINE_SCOPES is not set: without scopes this service cannot do anything.');
}

// Roles that may download the original of a quarantined file
// (comma-separated role IRIs). Required: the service does not start without.
const ADMIN_ROLES = (process.env.ADMIN_ROLES || '')
  .split(',')
  .map((role) => role.trim())
  .filter((role) => role.length);
if (!ADMIN_ROLES.length) {
  throw new Error('ADMIN_ROLES is not set: it says who may download the original of a quarantined file.');
}

// Folder that the `share://` IRIs of physical files refer to.
const STORAGE_PATH = '/share';
// Folder that malicious files are moved to. A subfolder of the storage
// folder: a file can only be moved within a volume.
const QUARANTINE_PATH = '/share/quarantine';
// Folder to mount your own placeholder files (placeholder.<extension>) in.
// Not under /config: the template compiles what is mounted there into the
// service.
const CUSTOM_PLACEHOLDER_PATH = '/placeholders';
// Placeholder files of this service, used where there is no own one.
const PLACEHOLDER_PATH = '/app/placeholders';

// Value of stix:result that makes a file go into quarantine.
const MALICIOUS_RESULT = 'malicious';

export {
  ADMIN_ROLES,
  ALLOWED_DELTA_SIZE,
  LOG_INCOMING_DELTA,
  GRAPH_SCOPES,
  STORAGE_PATH,
  QUARANTINE_PATH,
  CUSTOM_PLACEHOLDER_PATH,
  PLACEHOLDER_PATH,
  MALICIOUS_RESULT,
};
