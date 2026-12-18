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

package httpapi

import (
	"crypto/hmac"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/elcamino/sprag/internal/blob"
	"github.com/elcamino/sprag/internal/store"
	"github.com/go-chi/chi/v5"
)

// requireAdminAPIToken authenticates machine clients with the static bearer
// token from ADMIN_API_TOKEN. Comparing through hmac.Equal keeps the check
// constant-time. When no token is configured the whole /admin/api tree stays
// closed, so the feature is opt-in.
func (s *Server) requireAdminAPIToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		configured := s.cfg.AdminAPIToken
		if configured == "" || token == "" || !hmac.Equal([]byte(token), []byte(configured)) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="sprag admin api"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "admin API token required")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// bearerToken extracts the credential from an Authorization: Bearer header.
// Tokens are intentionally not accepted from the query string, where they
// would end up in proxy and access logs.
func bearerToken(r *http.Request) string {
	scheme, value, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(value)
}

type adminAPIPageRequest struct {
	Title       string `json:"title"`
	PIN         string `json:"pin"`
	ExpiresAt   string `json:"expires_at"`
	MaxFileSize *int64 `json:"max_file_size"`
	MaxFiles    *int64 `json:"max_files"`
	MaxBytes    *int64 `json:"max_bytes"`
}

// handleAdminAPICreatePage creates an intake page through the same validation
// and store path as the browser admin UI. It returns the numeric page id and
// the public intake URL.
func (s *Server) handleAdminAPICreatePage(w http.ResponseWriter, r *http.Request) {
	var req adminAPIPageRequest
	if !decodeRequest(w, r, &req) {
		return
	}
	// Sprag's data model stores one per-file ceiling (max_file_size). A
	// file-count or total-byte cap does not exist and enforcing one would
	// require a schema change, so the API refuses those fields instead of
	// silently ignoring them.
	if req.MaxFiles != nil || req.MaxBytes != nil {
		writeError(w, http.StatusBadRequest, "unsupported_limit",
			"max_files and max_bytes are not supported; use max_file_size for a per-file limit")
		return
	}
	page, err := s.createPage(r.Context(), pageRequest{
		Title:       req.Title,
		PIN:         req.PIN,
		ExpiresAt:   req.ExpiresAt,
		MaxFileSize: req.MaxFileSize,
	})
	if err != nil {
		writeRequestError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":  page.ID,
		"url": s.shareURL(page.Slug),
	})
}

type adminAPIPage struct {
	store.Page
	URL string `json:"url"`
}

func (s *Server) handleAdminAPIListPages(w http.ResponseWriter, r *http.Request) {
	pages, err := s.store.ListPages(r.Context())
	if err != nil {
		s.serverError(w, err)
		return
	}
	out := make([]adminAPIPage, 0, len(pages))
	for _, page := range pages {
		out = append(out, adminAPIPage{Page: page, URL: s.shareURL(page.Slug)})
	}
	writeJSON(w, http.StatusOK, out)
}

type adminAPISubmissionFile struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Size        int64     `json:"size"`
	ContentType string    `json:"content_type,omitempty"`
	StorageKey  string    `json:"storage_key"`
	UploadedAt  time.Time `json:"uploaded_at"`
}

type adminAPISubmission struct {
	ID            string                   `json:"id"`
	PageID        int64                    `json:"page_id"`
	CreatedAt     *time.Time               `json:"created_at,omitempty"`
	ReceiptStatus string                   `json:"receipt_status,omitempty"`
	FileCount     int                      `json:"file_count"`
	TotalBytes    int64                    `json:"total_bytes"`
	Files         []adminAPISubmissionFile `json:"files"`
}

// handleAdminAPIListSubmissions groups a page's uploads by their immutable
// submission envelope, reusing the same upload listing the admin UI reads.
func (s *Server) handleAdminAPIListSubmissions(w http.ResponseWriter, r *http.Request) {
	pageID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("page_id")), 10, 64)
	if err != nil || pageID <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_page_id", "page_id must be a positive integer")
		return
	}
	if _, err := s.store.GetPage(r.Context(), pageID); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "page not found")
		return
	} else if err != nil {
		s.serverError(w, err)
		return
	}
	uploads, err := s.store.ListUploads(r.Context(), pageID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	submissions := make([]adminAPISubmission, 0)
	index := map[string]int{}
	for _, upload := range uploads {
		if upload.SubmissionID == "" {
			continue
		}
		idx, ok := index[upload.SubmissionID]
		if !ok {
			idx = len(submissions)
			index[upload.SubmissionID] = idx
			submissions = append(submissions, adminAPISubmission{
				ID:            upload.SubmissionID,
				PageID:        upload.PageID,
				CreatedAt:     upload.SubmissionUploadedAt,
				ReceiptStatus: upload.ReceiptStatus,
				Files:         []adminAPISubmissionFile{},
			})
		}
		submission := &submissions[idx]
		submission.Files = append(submission.Files, adminAPISubmissionFile{
			ID:          upload.ID,
			Name:        upload.OriginalName,
			Size:        upload.SizeBytes,
			ContentType: upload.ContentType,
			StorageKey:  upload.S3Key,
			UploadedAt:  upload.UploadedAt,
		})
		submission.FileCount++
		submission.TotalBytes += upload.SizeBytes
	}
	writeJSON(w, http.StatusOK, submissions)
}

// handleAdminAPIDownloadFile streams one stored object for a submission. The
// response is a one-shot authenticated stream, never a durable URL: the bearer
// token is required on every request and the response is marked no-store.
func (s *Server) handleAdminAPIDownloadFile(w http.ResponseWriter, r *http.Request) {
	submissionID := strings.TrimSpace(chi.URLParam(r, "submissionID"))
	name := strings.TrimSpace(chi.URLParam(r, "name"))
	if submissionID == "" || name == "" {
		writeError(w, http.StatusBadRequest, "invalid_file", "submission id and file name are required")
		return
	}
	var pageID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("page_id")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_page_id", "page_id must be a positive integer")
			return
		}
		pageID = id
	}
	upload, err := s.store.GetUploadBySubmissionName(r.Context(), submissionID, name, pageID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	page, err := s.store.GetPage(r.Context(), upload.PageID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	body, err := s.blobs.Download(r.Context(), upload.S3Key)
	if errors.Is(err, blob.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "file object not found")
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer body.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(upload.SizeBytes, 10))
	w.Header().Set("Content-Disposition", contentDisposition(upload.OriginalName))
	w.Header().Set("Cache-Control", "no-store")
	// Expose which upload row was served so callers can disambiguate duplicate
	// file names within one submission.
	w.Header().Set("X-Sprag-Upload-ID", strconv.FormatInt(upload.ID, 10))
	if _, err := io.Copy(w, body); err != nil {
		if r.Context().Err() != nil {
			return
		}
		s.logger.Error("admin API download stream failed", "upload_id", upload.ID, "error", err)
		panic(http.ErrAbortHandler)
	}
	if _, err := s.store.RecordCustodyEvent(r.Context(), store.CustodyEventCreate{
		PageID:    page.ID,
		UploadID:  &upload.ID,
		EventType: "file.downloaded",
		Actor:     "admin-api",
		Detail:    adminActionDetail(page, map[string]any{"bytes": upload.SizeBytes}),
	}); err != nil {
		s.logger.Error("record custody event failed", "upload_id", upload.ID, "event_type", "file.downloaded", "error", err)
	}
}
