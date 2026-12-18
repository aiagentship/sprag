// Sprag - a post-quantum-safe end-to-end encrypted file dropbox.
// Copyright (C) 2026 Tobias von Dewitz <tobias@vondewitz.org>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package httpapi_test

import (
	"net/http"
	"strings"
	"testing"

	httpapi "github.com/elcamino/sprag/internal/http"
)

const testAdminAPIToken = "test-admin-api-token-0123456789"

func TestAdminAPIRequiresBearerToken(t *testing.T) {
	handler := adminAPIHandler(t)

	missing := perform(t, handler, http.MethodGet, "/admin/api/pages", nil, nil, nil)
	if missing.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d body=%s", missing.Code, missing.Body.String())
	}
	if got := missing.Header().Get("WWW-Authenticate"); !strings.Contains(got, "Bearer") {
		t.Fatalf("missing token challenge = %q", got)
	}

	wrong := perform(t, handler, http.MethodGet, "/admin/api/pages", nil, nil, adminAPIBearer("not-the-token"))
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d body=%s", wrong.Code, wrong.Body.String())
	}

	// Query-string credentials would leak into logs and are never accepted.
	query := perform(t, handler, http.MethodGet, "/admin/api/pages?token="+testAdminAPIToken, nil, nil, nil)
	if query.Code != http.StatusUnauthorized {
		t.Fatalf("query token status = %d body=%s", query.Code, query.Body.String())
	}

	// The scheme is case-insensitive per RFC 7235.
	ok := perform(t, handler, http.MethodGet, "/admin/api/pages", nil, nil, map[string]string{
		"Authorization": "bearer " + testAdminAPIToken,
	})
	if ok.Code != http.StatusOK || strings.TrimSpace(ok.Body.String()) != "[]" {
		t.Fatalf("valid token status = %d body=%s", ok.Code, ok.Body.String())
	}
}

func TestAdminAPIIsDisabledWithoutConfiguredToken(t *testing.T) {
	handler, _ := newTestHandler(t)
	resp := perform(t, handler, http.MethodGet, "/admin/api/pages", nil, nil, adminAPIBearer(testAdminAPIToken))
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("unconfigured token status = %d body=%s", resp.Code, resp.Body.String())
	}
}

func TestAdminAPICreatesAndListsPages(t *testing.T) {
	handler := adminAPIHandler(t)

	create := performJSON(t, handler, http.MethodPost, "/admin/api/pages", map[string]any{
		"title":      "Automated intake",
		"pin":        "2468",
		"expires_at": "2026-06-17T12:00:00Z",
	}, nil, adminAPIBearer(testAdminAPIToken))
	if create.Code != http.StatusCreated {
		t.Fatalf("create page status = %d body=%s", create.Code, create.Body.String())
	}
	var page struct {
		ID  int64  `json:"id"`
		URL string `json:"url"`
	}
	decodeJSON(t, create.Body.Bytes(), &page)
	if page.ID != 1 || !strings.Contains(page.URL, "/u/") {
		t.Fatalf("unexpected create response: %#v", page)
	}
	slug := page.URL[strings.LastIndex(page.URL, "/")+1:]

	meta := perform(t, handler, http.MethodGet, "/api/u/"+slug, nil, nil, nil)
	if meta.Code != http.StatusOK {
		t.Fatalf("public metadata status = %d body=%s", meta.Code, meta.Body.String())
	}
	var public struct {
		Title       string `json:"title"`
		PinRequired bool   `json:"pin_required"`
	}
	decodeJSON(t, meta.Body.Bytes(), &public)
	if public.Title != "Automated intake" || !public.PinRequired {
		t.Fatalf("unexpected public metadata: %#v", public)
	}

	// The PIN was hashed through the same path as the browser admin UI.
	upload := performMultipart(t, handler, "/api/u/"+slug, "file", "late.txt", []byte("no pin"), nil)
	if upload.Code != http.StatusForbidden {
		t.Fatalf("upload without PIN status = %d body=%s", upload.Code, upload.Body.String())
	}

	list := perform(t, handler, http.MethodGet, "/admin/api/pages", nil, nil, adminAPIBearer(testAdminAPIToken))
	if list.Code != http.StatusOK {
		t.Fatalf("list pages status = %d body=%s", list.Code, list.Body.String())
	}
	var pages []struct {
		ID    int64  `json:"id"`
		URL   string `json:"url"`
		Title string `json:"title"`
	}
	decodeJSON(t, list.Body.Bytes(), &pages)
	if len(pages) != 1 || pages[0].ID != page.ID || pages[0].URL != page.URL || pages[0].Title != "Automated intake" {
		t.Fatalf("unexpected page list: %#v", pages)
	}
	if strings.Contains(list.Body.String(), "pin_hash") {
		t.Fatalf("page list leaked the PIN hash: %s", list.Body.String())
	}
}

func TestAdminAPICreatePageRejectsUnsupportedLimits(t *testing.T) {
	handler := adminAPIHandler(t)
	for _, body := range []map[string]any{
		{"title": "Too many", "max_files": 10},
		{"title": "Too big", "max_bytes": 1024},
	} {
		resp := performJSON(t, handler, http.MethodPost, "/admin/api/pages", body, nil, adminAPIBearer(testAdminAPIToken))
		if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "unsupported_limit") {
			t.Fatalf("limits %v status = %d body=%s", body, resp.Code, resp.Body.String())
		}
	}

	missingTitle := performJSON(t, handler, http.MethodPost, "/admin/api/pages", map[string]any{"title": " "}, nil, adminAPIBearer(testAdminAPIToken))
	if missingTitle.Code != http.StatusBadRequest || !strings.Contains(missingTitle.Body.String(), "title_required") {
		t.Fatalf("empty title status = %d body=%s", missingTitle.Code, missingTitle.Body.String())
	}
}

func TestAdminAPIListsSubmissions(t *testing.T) {
	handler := adminAPIHandler(t)
	slug := adminAPICreatePage(t, handler, map[string]any{"title": "Submissions"})
	const submissionID = "sub-abc12345"
	for _, file := range []struct{ name, body string }{
		{"first.txt", "one"},
		{"second.txt", "two"},
	} {
		upload := performMultipartFields(t, handler, "/api/u/"+slug,
			map[string]string{"submission_id": submissionID}, "file", file.name, []byte(file.body), nil)
		if upload.Code != http.StatusCreated {
			t.Fatalf("upload %s status = %d body=%s", file.name, upload.Code, upload.Body.String())
		}
	}

	resp := perform(t, handler, http.MethodGet, "/admin/api/submissions?page_id=1", nil, nil, adminAPIBearer(testAdminAPIToken))
	if resp.Code != http.StatusOK {
		t.Fatalf("list submissions status = %d body=%s", resp.Code, resp.Body.String())
	}
	var submissions []struct {
		ID         string `json:"id"`
		PageID     int64  `json:"page_id"`
		FileCount  int    `json:"file_count"`
		TotalBytes int64  `json:"total_bytes"`
		Files      []struct {
			Name       string `json:"name"`
			Size       int64  `json:"size"`
			StorageKey string `json:"storage_key"`
		} `json:"files"`
	}
	decodeJSON(t, resp.Body.Bytes(), &submissions)
	if len(submissions) != 1 {
		t.Fatalf("expected one submission, got %#v", submissions)
	}
	submission := submissions[0]
	if submission.ID != submissionID || submission.PageID != 1 || submission.FileCount != 2 || submission.TotalBytes != 6 {
		t.Fatalf("unexpected submission: %#v", submission)
	}
	if len(submission.Files) != 2 {
		t.Fatalf("expected two files, got %#v", submission.Files)
	}
	for _, file := range submission.Files {
		if file.Name == "" || file.Size == 0 || file.StorageKey == "" || !strings.Contains(file.StorageKey, slug) {
			t.Fatalf("unexpected file entry: %#v", file)
		}
	}

	missing := perform(t, handler, http.MethodGet, "/admin/api/submissions", nil, nil, adminAPIBearer(testAdminAPIToken))
	if missing.Code != http.StatusBadRequest {
		t.Fatalf("missing page_id status = %d body=%s", missing.Code, missing.Body.String())
	}
	unknown := perform(t, handler, http.MethodGet, "/admin/api/submissions?page_id=999", nil, nil, adminAPIBearer(testAdminAPIToken))
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown page_id status = %d body=%s", unknown.Code, unknown.Body.String())
	}
}

func TestAdminAPIDownloadsSubmissionFile(t *testing.T) {
	handler := adminAPIHandler(t)
	slug := adminAPICreatePage(t, handler, map[string]any{"title": "Downloads"})
	const submissionID = "sub-download01"
	upload := performMultipartFields(t, handler, "/api/u/"+slug,
		map[string]string{"submission_id": submissionID}, "file", "report.txt", []byte("hello world"), nil)
	if upload.Code != http.StatusCreated {
		t.Fatalf("upload status = %d body=%s", upload.Code, upload.Body.String())
	}

	download := perform(t, handler, http.MethodGet, "/admin/api/submissions/"+submissionID+"/files/report.txt", nil, nil, adminAPIBearer(testAdminAPIToken))
	if download.Code != http.StatusOK {
		t.Fatalf("download status = %d body=%s", download.Code, download.Body.String())
	}
	if download.Body.String() != "hello world" {
		t.Fatalf("download body = %q", download.Body.String())
	}
	if got := download.Header().Get("Content-Disposition"); !strings.Contains(got, "report.txt") {
		t.Fatalf("content disposition = %q", got)
	}
	if got := download.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("cache control = %q", got)
	}
	if download.Header().Get("X-Sprag-Upload-ID") == "" {
		t.Fatal("missing upload id header")
	}

	// page_id narrows an otherwise globally-scoped submission id.
	scoped := perform(t, handler, http.MethodGet, "/admin/api/submissions/"+submissionID+"/files/report.txt?page_id=1", nil, nil, adminAPIBearer(testAdminAPIToken))
	if scoped.Code != http.StatusOK {
		t.Fatalf("scoped download status = %d body=%s", scoped.Code, scoped.Body.String())
	}
	wrongPage := perform(t, handler, http.MethodGet, "/admin/api/submissions/"+submissionID+"/files/report.txt?page_id=999", nil, nil, adminAPIBearer(testAdminAPIToken))
	if wrongPage.Code != http.StatusNotFound {
		t.Fatalf("wrong page download status = %d body=%s", wrongPage.Code, wrongPage.Body.String())
	}

	unauthenticated := perform(t, handler, http.MethodGet, "/admin/api/submissions/"+submissionID+"/files/report.txt", nil, nil, nil)
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated download status = %d", unauthenticated.Code)
	}
	unknown := perform(t, handler, http.MethodGet, "/admin/api/submissions/"+submissionID+"/files/missing.txt", nil, nil, adminAPIBearer(testAdminAPIToken))
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown file status = %d body=%s", unknown.Code, unknown.Body.String())
	}

	// A second file with the same name: the newest upload is served and the
	// response header tells the caller which row it got.
	duplicate := performMultipartFields(t, handler, "/api/u/"+slug,
		map[string]string{"submission_id": submissionID}, "file", "report.txt", []byte("second"), nil)
	if duplicate.Code != http.StatusCreated {
		t.Fatalf("duplicate upload status = %d body=%s", duplicate.Code, duplicate.Body.String())
	}
	newest := perform(t, handler, http.MethodGet, "/admin/api/submissions/"+submissionID+"/files/report.txt", nil, nil, adminAPIBearer(testAdminAPIToken))
	if newest.Code != http.StatusOK || newest.Body.String() != "second" {
		t.Fatalf("newest duplicate download = %d %q", newest.Code, newest.Body.String())
	}

	// Downloads through the API are audited like browser admin downloads.
	session := loginAdmin(t, handler)
	manifest := perform(t, handler, http.MethodGet, "/api/admin/pages/1/manifest", nil, session, nil)
	if manifest.Code != http.StatusOK {
		t.Fatalf("manifest status = %d body=%s", manifest.Code, manifest.Body.String())
	}
	if !strings.Contains(manifest.Body.String(), `"actor":"admin-api"`) || !strings.Contains(manifest.Body.String(), "file.downloaded") {
		t.Fatalf("manifest missing admin API download event: %s", manifest.Body.String())
	}
}

func adminAPIHandler(t *testing.T) http.Handler {
	t.Helper()
	handler, _ := newTestHandlerWithConfig(t, func(cfg *httpapi.Config) {
		cfg.AdminAPIToken = testAdminAPIToken
	})
	return handler
}

func adminAPIBearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

func adminAPICreatePage(t *testing.T, handler http.Handler, body map[string]any) string {
	t.Helper()
	create := performJSON(t, handler, http.MethodPost, "/admin/api/pages", body, nil, adminAPIBearer(testAdminAPIToken))
	if create.Code != http.StatusCreated {
		t.Fatalf("admin API create page status = %d body=%s", create.Code, create.Body.String())
	}
	var page struct {
		URL string `json:"url"`
	}
	decodeJSON(t, create.Body.Bytes(), &page)
	return page.URL[strings.LastIndex(page.URL, "/")+1:]
}
