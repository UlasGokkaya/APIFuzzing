package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func performRequest(t *testing.T, h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEndpointStatuses(t *testing.T) {
	h := newHandler()
	tests := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "health returns ok",
			method:     http.MethodGet,
			target:     "/health",
			wantStatus: http.StatusOK,
			wantBody:   `"status":"ok"`,
		},
		{
			name:       "missing name panics",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"age":30,"email":"alice@example.com"}`,
			wantStatus: http.StatusInternalServerError,
			wantBody:   "internal error",
		},
		{
			name:       "null name panics",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":null,"age":30}`,
			wantStatus: http.StatusInternalServerError,
			wantBody:   "internal error",
		},
		{
			name:       "age overflow panics before range check",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":9999999}`,
			wantStatus: http.StatusInternalServerError,
			wantBody:   "internal error",
		},
		{
			name:       "age just over overflow threshold panics",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":9223373}`,
			wantStatus: http.StatusInternalServerError,
			wantBody:   "internal error",
		},
		{
			name:       "age at overflow boundary reaches range check",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":9223372}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid JSON returns 400",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "non-integer age returns 400",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":"thirty"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing age returns 400",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "negative age returns 400",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":-1}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "age above maximum returns 400",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":151}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "minimum age accepted",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":0}`,
			wantStatus: http.StatusCreated,
			wantBody:   `"age":0`,
		},
		{
			name:       "maximum age accepted",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":150}`,
			wantStatus: http.StatusCreated,
			wantBody:   `"age":150`,
		},
		{
			name:       "valid user accepted",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"alice","age":30,"email":"alice@example.com"}`,
			wantStatus: http.StatusCreated,
			wantBody:   `"name":"alice"`,
		},
		{
			name:       "name over max length returns 400",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"` + strings.Repeat("a", 65) + `","age":30}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "name at max length accepted",
			method:     http.MethodPost,
			target:     "/users",
			body:       `{"name":"` + strings.Repeat("a", 64) + `","age":30}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "valid item returns 200",
			method:     http.MethodGet,
			target:     "/items/5",
			wantStatus: http.StatusOK,
			wantBody:   `"id":5`,
		},
		{
			name:       "negative item id panics",
			method:     http.MethodGet,
			target:     "/items/-1",
			wantStatus: http.StatusInternalServerError,
			wantBody:   "internal error",
		},
		{
			name:       "item id 100 panics",
			method:     http.MethodGet,
			target:     "/items/100",
			wantStatus: http.StatusInternalServerError,
			wantBody:   "internal error",
		},
		{
			name:       "non-numeric item id returns 400",
			method:     http.MethodGet,
			target:     "/items/abc",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "search without q returns 400",
			method:     http.MethodGet,
			target:     "/search",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "search scores matching pairs",
			method:     http.MethodGet,
			target:     "/search?q=hello",
			wantStatus: http.StatusOK,
			wantBody:   `"score":1`,
		},
		{
			name:       "search with empty q returns zero score",
			method:     http.MethodGet,
			target:     "/search?q=",
			wantStatus: http.StatusOK,
			wantBody:   `"score":0`,
		},
		{
			name:       "upload is accepted",
			method:     http.MethodPost,
			target:     "/upload",
			body:       "abc",
			wantStatus: http.StatusOK,
			wantBody:   `"stored":`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := performRequest(t, h, tc.method, tc.target, tc.body)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("body = %q, want it to contain %q", rec.Body.String(), tc.wantBody)
			}
			if tc.wantStatus == http.StatusInternalServerError && rec.Body.String() != "internal error" {
				t.Fatalf("500 body = %q, want %q", rec.Body.String(), "internal error")
			}
		})
	}
}

func TestCreateUserSuccessResponse(t *testing.T) {
	h := newHandler()
	const body = `{"name":"alice","age":30,"email":"alice@example.com"}`

	rec := performRequest(t, h, http.MethodPost, "/users", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body = %q", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want %q", ct, "application/json")
	}

	var first User
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode response: %v; body = %q", err, rec.Body.String())
	}
	if first.ID <= 0 {
		t.Fatalf("id = %d, want positive", first.ID)
	}
	if first.Name != "alice" || first.Age != 30 || first.Email != "alice@example.com" {
		t.Fatalf("unexpected user: %+v", first)
	}

	rec2 := performRequest(t, h, http.MethodPost, "/users", body)
	if rec2.Code != http.StatusCreated {
		t.Fatalf("second status = %d, want %d", rec2.Code, http.StatusCreated)
	}
	var second User
	if err := json.Unmarshal(rec2.Body.Bytes(), &second); err != nil {
		t.Fatalf("decode second response: %v", err)
	}
	if second.ID <= first.ID {
		t.Fatalf("second id = %d, want greater than first id %d", second.ID, first.ID)
	}
}

func TestGetItemSuccessResponse(t *testing.T) {
	h := newHandler()
	rec := performRequest(t, h, http.MethodGet, "/items/5", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body = %q", rec.Code, http.StatusOK, rec.Body.String())
	}
	var item Item
	if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil {
		t.Fatalf("decode response: %v; body = %q", err, rec.Body.String())
	}
	if item.ID != 5 || item.Name != "item-5" {
		t.Fatalf("unexpected item: %+v", item)
	}
}

func TestSearchEchoesQuery(t *testing.T) {
	h := newHandler()
	rec := performRequest(t, h, http.MethodGet, "/search?q=aabb", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body = %q", rec.Code, http.StatusOK, rec.Body.String())
	}
	var resp searchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v; body = %q", err, rec.Body.String())
	}
	if resp.Q != "aabb" || resp.Score != 2 {
		t.Fatalf("unexpected search response: %+v", resp)
	}
}

func TestUploadGrowsStoredCounter(t *testing.T) {
	h := newHandler()
	decodeStored := func(rec *httptest.ResponseRecorder) int64 {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d; body = %q", rec.Code, http.StatusOK, rec.Body.String())
		}
		var resp uploadResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v; body = %q", err, rec.Body.String())
		}
		return resp.Stored
	}

	const firstBody = "hello"
	firstStored := decodeStored(performRequest(t, h, http.MethodPost, "/upload", firstBody))
	if firstStored < int64(len(firstBody)) {
		t.Fatalf("stored = %d, want at least %d", firstStored, len(firstBody))
	}

	const secondBody = " world!"
	secondStored := decodeStored(performRequest(t, h, http.MethodPost, "/upload", secondBody))
	if secondStored != firstStored+int64(len(secondBody)) {
		t.Fatalf("stored = %d, want %d", secondStored, firstStored+int64(len(secondBody)))
	}

	thirdStored := decodeStored(performRequest(t, h, http.MethodPost, "/upload", ""))
	if thirdStored != secondStored {
		t.Fatalf("stored after empty upload = %d, want %d", thirdStored, secondStored)
	}
}
