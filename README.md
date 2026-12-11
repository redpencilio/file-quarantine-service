# File quarantine service

Moves files that were detected as malware out of circulation.

The [virus-scanner-service](https://github.com/redpencilio/virus-scanner-service) scans uploaded files and stores the result as a `stix:MalwareAnalysis`, but does not touch the file. This service listens to [delta's](https://github.com/mu-semtech/delta-notifier) about those results. When a file gets the result `malicious`:

1. The file is moved to the quarantine folder, keeping its file name and subfolder (e.g. `flattened-pdfs/<id>.pdf` goes to `quarantine/flattened-pdfs/<id>.pdf`). Files on the share are named by a generated id, not by the name they were uploaded with, so two files never end up at the same place in quarantine.
2. A placeholder file is put at the original path, so the file resource and everything referring to it (documents, downloads, ...) keep working.
3. The physical file resource is marked with `ext:quarantinedAt`.

Files with result `benign` or `unknown` are left alone. The file resources themselves are not changed, so `nfo:fileSize` keeps the size of the original file.

## Getting started
Add the service to `docker-compose.yml`. It needs write access to the folder the file services store their files in, and the scopes for its queries: one per graph files are stored in, written as `graph=scope` pairs.

```yaml
  file-quarantine:
    image: kanselarij/file-quarantine-service
    environment:
      ADMIN_ROLES: "http://themis.vlaanderen.be/id/gebruikersrol/9a969b13-e80b-424f-8a82-a402bcb42bc5"
      QUARANTINE_SCOPES: >-
        http://mu.semte.ch/graphs/organizations/kanselarij=http://services.semantic.works/file-quarantine-service/kanselarij,
        http://mu.semte.ch/graphs/organizations/minister=http://services.semantic.works/file-quarantine-service/minister
    volumes:
      - ./data/files:/share
```

The service does not use sudo queries. Each query carries one of the scopes, and the authorization config ([sparql-parser](https://github.com/mu-semtech/sparql-parser)) decides what a scope may do. Give each scope read access to one graph, and write access for the quarantine mark in that graph:

```lisp
(define-graph kanselarij-for-quarantine ("http://mu.semte.ch/graphs/organizations/kanselarij")
  ("nfo:FileDataObject" -> "ext:quarantinedAt"))

(with-scope "http://services.semantic.works/file-quarantine-service/kanselarij"
  (grant (read write)
         :to kanselarij-for-quarantine
         :for "public"))

(define-graph minister-for-quarantine ("http://mu.semte.ch/graphs/organizations/minister")
  ("nfo:FileDataObject" -> "ext:quarantinedAt"))

(with-scope "http://services.semantic.works/file-quarantine-service/minister"
  (grant (read write)
         :to minister-for-quarantine
         :for "public"))
```

Why one scope per graph: the service cannot choose the graph a write goes to; the authorization layer writes to every graph the scope may write to. With one graph per scope, a file is found and marked in the graph it is in. A file that is in several graphs is marked in each of them.

Why the graph is listed with each scope: a delta says in which graph a malware-analysis was stored, so the service only uses the scope of that graph. A catch-up uses all scopes. A result in a graph that is not listed is ignored.

The grants are for the group every request belongs to (`"public"` here), because the service has no user session. They only apply to requests with that scope. A read grant gives access to the whole graph; the write grant is limited to the listed type and predicate.

Use following snippet in the delta-notifier config:

```js
{
  match: {
    predicate: {
      type: 'uri',
      value: 'http://docs.oasis-open.org/cti/ns/stix#result'
    },
    object: {
      value: 'malicious'
    }
  },
  callback: {
    url: 'http://file-quarantine/delta',
    method: 'POST'
  },
  options: {
    resourceFormat: 'v0.0.1',
    gracePeriod: 250
  }
},
```

Only the download of a quarantined file may be reachable from outside the stack. If you want that, add this one route to the dispatcher, and nothing else of this service:

```elixir
get "/quarantined-files/:id/download", %{ layer: :api } do
  Proxy.forward conn, [], "http://file-quarantine/quarantined-files/" <> id <> "/download"
end
```

## Configuration
The following environment variables can be set on the service:

| Variable              | Description                                                                             | Default                |
|-----------------------|-----------------------------------------------------------------------------------------|------------------------|
| `QUARANTINE_SCOPES`   | Required. Comma-separated `graph=scope` pairs: the graphs files are stored in, each with the scope to send the queries for that graph with. The service does not start without it, or if an entry is written differently | |
| `ADMIN_ROLES`         | Required. Comma-separated role IRIs that may download the original of a quarantined file. The service does not start without it | |
| `ALLOWED_DELTA_SIZE`  | Maximum body size accepted on `POST /delta`                                             | `100mb`                |
| `LOG_INCOMING_DELTA`  | Log the body of each delta message that is received                                     | `false`                |

### Placeholders
The placeholder is chosen by file extension: `placeholder.<extension>` if there is one, `placeholder.txt` otherwise. The service has its own placeholders for `pdf`, `docx` and `txt`, in English.

To use your own, mount a folder with files named `placeholder.<extension>` on `/placeholders`:

```yaml
    volumes:
      - ./data/files:/share
      - ./config/file-quarantine/placeholders:/placeholders
```

An own placeholder replaces the one of the service for that extension, and adds extensions the service has none for (e.g. `placeholder.xlsx`). Where you provide none, the one of the service is used. An own `placeholder.txt` becomes the fallback for all other extensions.

### Quarantine folder
Malicious files are moved to the subfolder `quarantine` of the files volume. Other services that mount the volume can technically read that folder, but no file resource points to it.

The folder is always inside the files volume: a file is moved there, not copied, and a move cannot cross volumes.

## API
### POST /delta
Endpoint for delta-notifier. Responds `202 Accepted` and handles the delta afterward.

The delta only tells the service which malware-analyses to look at. Whether a file is quarantined is decided by what is stored in the database: the malware-analysis must exist there with result `malicious`.

### POST /catch-up
Quarantines all files that have a malicious result and are not quarantined yet, e.g. because a delta got lost while this service or delta-notifier was down. Nothing does this automatically: request it after the service or delta-notifier was down.

```bash
docker compose exec file-quarantine curl -X POST http://localhost/catch-up
```

Responds `200 OK` when done:

```json
{ "data": { "attributes": { "quarantined": 1, "alreadyQuarantined": 0, "failed": 0 } } }
```

### GET /quarantined-files/:id/download
Downloads the original of a quarantined file, the malware itself, by the uuid of the file (or draft file) it was uploaded as. The placeholder stays what the normal file download serves.

Only for logged-in users with one of the `ADMIN_ROLES`; a role the user is impersonating counts instead of their own. The service checks this itself, with a query on the session of the user. The file is sent as an attachment with content type `application/octet-stream`, so a browser saves it and never opens it. Each download is logged with the session.

Responds `403 Forbidden` for anyone else and `404 Not Found` if no quarantined file has this id.

## How it works
- **A file is quarantined only once.** Files marked with `ext:quarantinedAt` are skipped. If the mark is missing but the quarantine folder already holds the file, the file was moved before and is only marked. This prevents the placeholder from being quarantined as if it were the malware.
- **Move, then placeholder.** The file is moved to the quarantine folder and the placeholder is copied to its original path right after.
- **Files are handled one at a time,** so a delta arriving during a catch-up cannot handle the same file twice.
- **The scope decides the rights.** The session that comes in with a delta is passed on to the database, but within a scope only the grants of that scope apply, so a user's own rights do not widen what the service can do.

The scoped queries need a sparql-parser that no longer puts sudo rights in the delta of a sudo write. Version 0.0.15 still does: the delta of the virus scanner's malware-analysis then makes the queries of this service run as sudo, and marking the file fails. The file is still quarantined, and the mark is written by the next catch-up.

Anyone who can store a `stix:MalwareAnalysis` with result `malicious` can make a file go into quarantine. Do not give users write access to that type in the authorization config.

### Restoring a file
If a file was quarantined by mistake (false positive), copy it back from the quarantine folder to its original path. Leave the `ext:quarantinedAt` mark in place: without it, the next catch-up quarantines the file again, as its malicious malware-analysis still exists.
