package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// Bind the seek position to the filters that produced the page.
type eventCursor struct {
	At     time.Time `json:"t"`
	ID     string    `json:"id"`
	Filter string    `json:"f"`
}

func filterKey(f Filter) string {
	encoded, _ := json.Marshal(f)
	return digest(encoded)
}

func encodeCursor(last Record, filter Filter) string {
	token := eventCursor{last.Time.UTC().Truncate(time.Microsecond), last.ID, filterKey(filter)}
	encoded, _ := json.Marshal(token)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func decodeCursor(value string, filter Filter) (*eventCursor, error) {
	if value == "" {
		return nil, nil
	}
	invalid := errors.New("分页游标无效或筛选条件已改变，请从第一页重新查询")
	if len(value) > 512 {
		return nil, invalid
	}
	data, err := base64.RawURLEncoding.DecodeString(value)
	var token eventCursor
	if err != nil || json.Unmarshal(data, &token) != nil || token.At.IsZero() || !validID(token.ID) || token.Filter != filterKey(filter) {
		return nil, invalid
	}
	return &token, nil
}
