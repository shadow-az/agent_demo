package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

type API struct {
	store    Store
	rules    *RuleSet
	operator string
}

func (a API) routes(consoleDir string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := a.store.pool.Ping(r.Context()); err != nil {
			apiError(w, http.StatusServiceUnavailable, "数据库尚未就绪")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "rule_version": a.rules.Version,
			"capture_modes": []string{captureTargeted, captureFull}, "event_cursor": true, "tcp_lifecycle": true, "context_schema": 3})
	})
	mux.HandleFunc("POST /v1/events", a.ingest)
	mux.HandleFunc("GET /v1/context", a.contextList)
	mux.HandleFunc("GET /v1/events", a.list)
	mux.HandleFunc("GET /v1/events/summary", a.summary)
	mux.HandleFunc("GET /v1/events/{id}", a.event)
	mux.HandleFunc("PUT /v1/events/{id}/review", a.reviewEvent)
	mux.HandleFunc("POST /v1/risk-library/exports", a.riskLibraryExport)
	mux.HandleFunc("GET /v1/risk-library/exports/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		a.download(w, r, riskLibraryKind, "application/json")
	})
	mux.HandleFunc("POST /v1/events/{id}/evidence", a.evidence)
	mux.HandleFunc("GET /v1/evidence/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		a.download(w, r, "evidence", "application/zip")
	})
	mux.HandleFunc("POST /v1/lead-packs", a.createLeadPack)
	mux.HandleFunc("GET /v1/lead-packs", a.listLeadPacks)
	mux.HandleFunc("POST /v1/lead-packs/{id}/refresh", a.refreshLeadPack)
	mux.HandleFunc("GET /v1/lead-packs/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		a.download(w, r, leadPackKind, "application/zip")
	})
	mux.HandleFunc("POST /v1/reports", a.report)
	mux.HandleFunc("GET /v1/reports/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		a.download(w, r, "report", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	})
	mux.HandleFunc("POST /v1/products/outbound-risk-daily/exports", a.dailyExport)
	mux.HandleFunc("GET /v1/products/exports/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		a.download(w, r, "risk_csv", "text/csv; charset=utf-8")
	})
	mux.HandleFunc("GET /v1/exports/{id}", a.exportDetails)
	mux.HandleFunc("GET /v1/artifacts/{id}/access", a.accessHistory)
	mux.HandleFunc("POST /v1/exports/{id}/reproduce", a.reproduce)
	if file, err := os.Stat(filepath.Join(consoleDir, "index.html")); err == nil && !file.IsDir() {
		mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServer(http.Dir(filepath.Join(consoleDir, "assets")))))
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, filepath.Join(consoleDir, "index.html"))
		})
	}
	return mux
}

func (a API) ingest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxBatchBytes)
	var reader io.Reader = r.Body
	switch r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(reader)
		if err != nil {
			apiError(w, http.StatusBadRequest, "gzip 请求无法解压")
			return
		}
		defer z.Close()
		reader = z
	default:
		apiError(w, http.StatusUnsupportedMediaType, "仅支持 identity 或 gzip")
		return
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxBatchBytes+1))
	if len(data) > maxBatchBytes {
		apiError(w, http.StatusRequestEntityTooLarge, "批次解压后超过 1 MB")
		return
	}
	if err != nil {
		apiError(w, http.StatusBadRequest, "无法读取批次")
		return
	}
	var header struct {
		Schema int `json:"schema_ver"`
	}
	if json.Unmarshal(data, &header) == nil && header.Schema == 3 {
		var batch ContextBatch
		if err := decodeJSON(bytes.NewReader(data), &batch); err != nil {
			apiError(w, 400, "上下文批次格式无效")
			return
		}
		if err := batch.validate(); err != nil {
			apiError(w, 400, err.Error())
			return
		}
		result, err := a.store.ingestContext(r.Context(), batch)
		a.ingested(w, result, err)
		return
	}
	var batch Batch
	if err := decodeJSON(bytes.NewReader(data), &batch); err != nil {
		apiError(w, http.StatusBadRequest, "批次 JSON 无效 "+err.Error())
		return
	}
	if err := batch.validate(); err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	result, err := a.store.ingest(r.Context(), batch, a.rules)
	a.ingested(w, result, err)
}

func (a API) ingested(w http.ResponseWriter, result BatchResult, err error) {
	if errors.Is(err, errConflict) {
		apiError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func readFilter(params url.Values) (Filter, error) {
	filter := Filter{Host: params.Get("host_id"), Source: params.Get("source"), Status: params.Get("status"), Environment: params.Get("environment")}
	filter.CaptureMode, filter.PeerScope = params.Get("capture_mode"), params.Get("peer_scope")
	filter.EventID = params.Get("event_id")
	if filter.EventID != "" && !validID(filter.EventID) {
		return filter, errors.New("事件 ID 无效")
	}
	if value := params.Get("destination_ip"); value != "" {
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" {
			return filter, errors.New("对端 IP 无效")
		}
		filter.DestinationIP = ip.Unmap().String()
	}
	if value := params.Get("destination_port"); value != "" {
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return filter, errors.New("对端端口必须为 1 至 65535")
		}
		filter.DestinationPort = int32(port)
	}
	switch params.Get("view") {
	case "":
	case "risk":
		filter.RiskView = true
	default:
		return filter, errors.New("事件视图无效")
	}
	if filter.Host != "" && !validHost(filter.Host) {
		return filter, errors.New("主机 ID 无效")
	}
	if value := params.Get("pid"); value != "" {
		pid, err := strconv.ParseUint(value, 10, 32)
		if err != nil || pid == 0 {
			return filter, errors.New("PID 必须是 1 至 4294967295 的整数")
		}
		filter.PID = int64(pid)
	}
	if filter.Source != "" && !validSource(filter.Source) {
		return filter, errors.New("数据来源无效")
	}
	if !validEnvironment(filter.Environment) {
		return filter, errors.New("采集环境无效")
	}
	switch filter.CaptureMode {
	case "", captureTargeted, captureFull:
	default:
		return filter, errors.New("采集模式无效")
	}
	switch filter.PeerScope {
	case "":
	case scopeLoopback, scopePrivate, scopeOther:
		if filter.CaptureMode != captureFull {
			return filter, errors.New("对端范围筛选仅适用于全机 TCP")
		}
	default:
		return filter, errors.New("对端范围无效")
	}
	switch filter.Status {
	case "", "normal", "review", "alert":
	case statusObserved:
		if filter.CaptureMode != captureFull || filter.RiskView {
			return filter, errors.New("已观测状态仅适用于全机 TCP")
		}
	default:
		return filter, errors.New("事件状态无效")
	}
	for _, point := range []struct {
		key    string
		target **time.Time
	}{{"from", &filter.From}, {"to", &filter.To}} {
		if value := params.Get(point.key); value != "" {
			date, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return filter, fmt.Errorf("%s 必须是 RFC3339 时间", point.key)
			}
			utc := date.UTC()
			*point.target = &utc
		}
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		return filter, errors.New("结束时间必须晚于起始时间")
	}
	if mode := params.Get("pagination"); mode != "" && mode != "cursor" {
		return filter, errors.New("不支持的分页模式")
	}
	if params.Get("pagination") == "cursor" || params.Has("cursor") || params.Has("limit") {
		if filter.From == nil || filter.To == nil || filter.To.Sub(*filter.From) > 180*24*time.Hour {
			return filter, errors.New("请选择完整的查询时间范围，最长 180 天")
		}
		if params.Has("page") {
			return filter, errors.New("游标分页不能与页码同时使用")
		}
	}
	return filter, nil
}

func (a API) list(w http.ResponseWriter, r *http.Request) {
	params := r.URL.Query()
	filter, err := readFilter(params)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	size := 50
	if params.Has("limit") {
		size, err = strconv.Atoi(params.Get("limit"))
		if err != nil || size < 1 || size > 1000 {
			apiError(w, http.StatusBadRequest, "单页记录数应为 1 至 1000")
			return
		}
	}
	after, err := decodeCursor(params.Get("cursor"), filter)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	page := int64(1)
	if value := params.Get("page"); value != "" {
		page, err = strconv.ParseInt(value, 10, 32)
		if err != nil || page < 1 {
			apiError(w, http.StatusBadRequest, "页码必须为正整数")
			return
		}
	}
	limit := size + 1
	events, err := listRecords(r.Context(), a.store.pool, filter, (page-1)*int64(size), &limit, after)
	if err != nil {
		serverError(w, err)
		return
	}
	hasMore := len(events) > size
	if hasMore {
		events = events[:size]
	}
	if events == nil {
		events = []Record{}
	}
	var next string
	if hasMore && filter.From != nil && filter.To != nil {
		next = encodeCursor(events[len(events)-1], filter)
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "page": page, "has_more": hasMore, "next_cursor": next})
}

func (a API) summary(w http.ResponseWriter, r *http.Request) {
	filter, err := readFilter(r.URL.Query())
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	counts, err := a.store.summary(r.Context(), filter)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, counts)
}

func (a API) readEvent(w http.ResponseWriter, r *http.Request) (Record, bool) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "事件 ID 无效")
		return Record{}, false
	}
	record, err := a.store.event(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		apiError(w, http.StatusNotFound, "找不到该事件")
		return Record{}, false
	}
	if err != nil {
		serverError(w, err)
		return Record{}, false
	}
	return record, true
}

func (a API) event(w http.ResponseWriter, r *http.Request) {
	if record, ok := a.readEvent(w, r); ok {
		if record.Source == sourceLive && record.Status != statusObserved {
			review, err := readEventReview(r.Context(), a.store.pool, record.ID)
			if err != nil {
				serverError(w, err)
				return
			}
			record.Review = review
		}
		writeJSON(w, http.StatusOK, record)
	}
}

func (a API) evidence(w http.ResponseWriter, r *http.Request) {
	record, ok := a.readEvent(w, r)
	if !ok {
		return
	}
	artifact, err := a.store.requestEvidence(r.Context(), record, a.operator)
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Artifact
		Download string `json:"download_url"`
	}{artifact, "/v1/evidence/" + artifact.ID + "/download"})
}

func (a API) report(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Quarter     string `json:"quarter"`
		Source      string `json:"source"`
		Environment string `json:"environment"`
		CaptureMode string `json:"capture_mode"`
	}
	if err := decodeJSON(http.MaxBytesReader(w, r.Body, 4096), &request); err != nil {
		apiError(w, http.StatusBadRequest, "报表请求格式无效")
		return
	}
	from, to, err := quarterRange(request.Quarter)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.createExport(w, r, quarterlyReport, ExportSelection{
		From: from, To: to, Source: request.Source, Environment: request.Environment, Quarter: request.Quarter, CaptureMode: request.CaptureMode,
	}, nil)
}

func (a API) dailyExport(w http.ResponseWriter, r *http.Request) {
	var request struct {
		From        string `json:"from_date"`
		To          string `json:"to_date"`
		Source      string `json:"source"`
		Environment string `json:"environment"`
		CaptureMode string `json:"capture_mode"`
	}
	if err := decodeJSON(http.MaxBytesReader(w, r.Body, 4096), &request); err != nil {
		apiError(w, http.StatusBadRequest, "CSV 请求格式无效")
		return
	}
	from, to, err := dailyRange(request.From, request.To)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.createExport(w, r, dailyRisk, ExportSelection{
		From: from, To: to, Source: request.Source, Environment: request.Environment, CaptureMode: request.CaptureMode,
	}, nil)
}

func (a API) exportDetails(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "导出 ID 无效")
		return
	}
	run, err := readExport(r.Context(), a.store.pool, id)
	if errors.Is(err, pgx.ErrNoRows) {
		apiError(w, http.StatusNotFound, "找不到该导出记录")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (a API) reproduce(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "导出 ID 无效")
		return
	}
	a.createExport(w, r, "", ExportSelection{}, &id)
}

func (a API) createExport(w http.ResponseWriter, r *http.Request, product string, selection ExportSelection, originalID *string) {
	if (selection.Source != "" && !validSource(selection.Source)) || !validEnvironment(selection.Environment) {
		apiError(w, http.StatusBadRequest, "数据来源或采集环境无效")
		return
	}
	if selection.CaptureMode != "" && selection.CaptureMode != captureTargeted && selection.CaptureMode != captureFull {
		apiError(w, http.StatusBadRequest, "采集模式无效")
		return
	}
	if a.operator == "" {
		apiError(w, http.StatusServiceUnavailable, "未能识别网关运行账户，无法记录导出操作人")
		return
	}
	run, err := a.store.export(r.Context(), a.operator, product, selection, originalID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		apiError(w, http.StatusNotFound, "找不到该导出记录")
	case errors.Is(err, errExportVersion):
		apiError(w, http.StatusConflict, err.Error())
	case err != nil:
		serverError(w, err)
	default:
		writeJSON(w, http.StatusCreated, struct {
			ExportRun
			JobID  string `json:"job_id"`
			Status string `json:"status"`
		}{run, run.ID, "ready"})
	}
}

func (a API) download(w http.ResponseWriter, r *http.Request, kind, contentType string) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "制品 ID 无效")
		return
	}
	artifact, err := a.store.artifact(r.Context(), id, kind)
	if errors.Is(err, pgx.ErrNoRows) {
		apiError(w, http.StatusNotFound, "找不到该制品")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	if r.Method == http.MethodGet {
		if err := logAccess(r.Context(), a.store.pool, artifact, "download_requested", a.operator); err != nil {
			serverError(w, err)
			return
		}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": artifact.Filename}))
	w.Header().Set("X-Content-SHA256", artifact.SHA256)
	http.ServeContent(w, r, artifact.Filename, time.Time{}, bytes.NewReader(artifact.Content))
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("write response: %v", err)
	}
}

func apiError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("request failed: %v", err)
	apiError(w, http.StatusInternalServerError, "网关处理请求失败")
}
