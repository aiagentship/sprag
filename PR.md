# Add token-authenticated admin API for intake automation

## Summary

Adds a small machine-facing admin API under `/admin/api`, enabled by setting
`ADMIN_API_TOKEN`. Intake pages and submissions can be created and read without
a browser session, and stored files can be streamed back for automation. The
implementation reuses the existing store, page validation, PIN hashing and blob
download code; no database schema changes are needed.

## Authentication

Every request requires:

```
Authorization: Bearer <ADMIN_API_TOKEN>
```

The token is compared with `hmac.Equal` (constant time), is never accepted from
the query string (where it would leak into logs), and the whole API answers
`401` when `ADMIN_API_TOKEN` is unset. Responses are marked `Cache-Control:
no-store`. The token is redacted in the startup configuration log.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/admin/api/pages` | Create an intake page. |
| `GET` | `/admin/api/pages` | List pages with their public intake URLs. |
| `GET` | `/admin/api/submissions?page_id=<id>` | List submissions of a page with file names, sizes, storage keys and totals. |
| `GET` | `/admin/api/submissions/<submission-id>/files/<name>` | Stream one stored file. Optional `page_id` disambiguates. |

### Create a page

```bash
curl -sS -X POST "$SPRAG_URL/admin/api/pages" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"Client intake","pin":"1234","expires_at":"2027-01-01T00:00:00Z","max_file_size":104857600}'
# {"id":1,"url":"https://sprag.example/u/<slug>"}
```

`title` is required. `pin`, `expires_at` (RFC 3339) and `max_file_size` are
optional and go through the same validation as the browser admin UI, including
the global `MAX_FILE_SIZE` ceiling and bcrypt PIN hashing. `max_files` and
`max_bytes` are rejected with `unsupported_limit` because Sprag does not store
those limits; silently ignoring them would be misleading. Supporting them would
need two page columns plus enforcement inside the upload transaction.

### List submissions

```bash
curl -sS "$SPRAG_URL/admin/api/submissions?page_id=1" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN"
```

Each submission contains `id`, `page_id`, `created_at`, `receipt_status`,
`file_count`, `total_bytes` and a `files` array with `id`, `name`, `size`,
`content_type`, `storage_key` and `uploaded_at`. Uploader IP metadata is not
included.

### Download a file

```bash
curl -sS -OJ "$SPRAG_URL/admin/api/submissions/<submission-id>/files/report.pdf" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN"
```

The response is a one-shot authenticated stream (never a durable URL) with
`Content-Disposition`, `Content-Length`, `Cache-Control: no-store` and an
`X-Sprag-Upload-ID` header. When a submission holds several files with the same
name, the newest upload is served and the header identifies which row. The
download is recorded in the chain-of-custody log with actor `admin-api`.

## Tests

New tests in `internal/http/admin_api_test.go` cover:

- missing, wrong, query-string and case-variant bearer credentials
- the API staying closed when `ADMIN_API_TOKEN` is unset
- page creation with PIN/expiry, public metadata and PIN enforcement
- rejection of `max_files`/`max_bytes` and of an empty title
- submission grouping with names, sizes, storage keys and totals
- file streaming, `page_id` scoping, unknown files, unauthenticated access,
  duplicate-name resolution and the custody-log entry

`internal/config/config_test.go` additionally checks that `ADMIN_API_TOKEN` is
loaded and redacted.

## License

Sprag is GPL-3.0; this contribution keeps the existing license headers and is
provided under the same license.
