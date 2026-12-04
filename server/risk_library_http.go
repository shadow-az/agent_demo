package main

import (
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (a API) readReviewRequest(w http.ResponseWriter, r *http.Request, body any) bool {
	if a.operator == "" {
		apiError(w, http.StatusServiceUnavailable, "无法识别网关运行账户")
		return false
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		apiError(w, http.StatusUnsupportedMediaType, "请求必须为 application/json")
		return false
	}
	if err := decodeJSON(http.MaxBytesReader(w, r.Body, 8192), body); err != nil {
		apiError(w, http.StatusBadRequest, "请求格式无效")
		return false
	}
	return true
}

func (a API) reviewEvent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "事件 ID 无效")
		return
	}
	var request struct {
		Verdict          string `json:"verdict"`
		Note             string `json:"note"`
		PreviousRevision int64  `json:"previous_revision"`
	}
	if !a.readReviewRequest(w, r, &request) {
		return
	}
	request.Note = strings.TrimSpace(request.Note)
	if !validReviewVerdict(request.Verdict) || request.Note == "" || len(request.Note) > 2048 ||
		strings.ContainsRune(request.Note, 0) || request.PreviousRevision < 0 {
		apiError(w, http.StatusBadRequest, "请选择研判结论并填写有效依据（最多 2048 字节）")
		return
	}
	review, err := a.store.saveReview(r.Context(), id, a.operator, request.Verdict, request.Note, request.PreviousRevision)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		apiError(w, http.StatusNotFound, "找不到该事件")
	case errors.Is(err, errReviewIneligible), errors.Is(err, errReviewChanged):
		apiError(w, http.StatusConflict, err.Error())
	case err != nil:
		serverError(w, err)
	default:
		writeJSON(w, http.StatusOK, review)
	}
}

func (a API) riskLibraryExport(w http.ResponseWriter, r *http.Request) {
	if !a.readReviewRequest(w, r, new(struct{})) {
		return
	}
	library, err := a.store.exportRiskLibrary(r.Context(), a.operator)
	switch {
	case errors.Is(err, errNoRiskSamples), errors.Is(err, errRiskLibrarySize):
		apiError(w, http.StatusConflict, err.Error())
	case err != nil:
		serverError(w, err)
	default:
		writeJSON(w, http.StatusCreated, library)
	}
}
