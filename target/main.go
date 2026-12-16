// Command target is a deliberately buggy demo HTTP service used as a
// fuzzing target. Every intentional defect is marked with a
// "BUG(intentional):" comment.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"unicode/utf8"
)

const (
	defaultAddr     = ":8080"
	maxUploadBytes  = 10 << 20 // 10 MiB
	maxNameRunes    = 64
	ageScale        = int64(1_000_000_000_000)
	minAge          = int64(0)
	maxAge          = int64(150)
	itemCount       = 100
	sessionBufBytes = 64 << 10
)

var (
	// stateMu guards all mutable package-level state below.
	stateMu sync.Mutex

	nextUserID  int64
	uploadStore [][]byte
	totalStored int64

	items [itemCount]Item
)

// Item is the JSON representation returned by GET /items/{id}.
type Item struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// User is the JSON representation returned by POST /users.
type User struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Age   int64  `json:"age"`
	Email string `json:"email"`
}

// createUserRequest mirrors the accepted POST /users body.
type createUserRequest struct {
	Name  *string `json:"name"`
	Age   *int64  `json:"age"`
	Email string  `json:"email"`
}

type searchResponse struct {
	Q     string `json:"q"`
	Score int    `json:"score"`
}

type uploadResponse struct {
	Stored int64 `json:"stored"`
}

func init() {
	for i := range items {
		items[i] = Item{ID: i, Name: fmt.Sprintf("item-%d", i)}
	}
}

func main() {
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	tcpAddr := os.Getenv("TCP_ADDR")
	if tcpAddr == "" {
		tcpAddr = defaultTCPAddr
	}
	go func() {
		log.Printf("tcp listening on %s", tcpAddr)
		if err := serveTCPAddr(tcpAddr); err != nil {
			log.Fatalf("tcp listener: %v", err)
		}
	}()
	log.Printf("listening on %s", addr)
	if err := http.ListenAndServe(addr, newHandler()); err != nil {
		log.Fatal(err)
	}
}

// newHandler wires up the routes and wraps the mux with panic recovery.
func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handleHealth)
	mux.HandleFunc("POST /users", handleCreateUser)
	mux.HandleFunc("GET /search", handleSearch)
	mux.HandleFunc("POST /upload", handleUpload)
	mux.HandleFunc("GET /items/{id}", handleGetItem)
	return recoverMiddleware(mux)
}

// recoverMiddleware keeps the process alive when a handler panics and turns
// the panic into a plain 500 response.
func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic recovered on %s %s: %v", r.Method, r.URL.Path, rec)
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("internal error"))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write JSON response: %v", err)
	}
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
	}{Status: "ok"})
}

func handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Age == nil {
		http.Error(w, "age is required", http.StatusBadRequest)
		return
	}

	age := *req.Age
	// BUG(intentional): age*1000000000000 overflows int64 for ages above
	// 9223372; instead of rejecting such input with 400 we panic (recovered as
	// 500). This check runs BEFORE the 0..150 range validation, so e.g.
	// age=9999999 panics even though it is also out of range.
	scaled := age * ageScale
	if age > 0 && scaled/ageScale != age {
		panic("age overflow")
	}
	if age < minAge || age > maxAge {
		http.Error(w, "age must be between 0 and 150", http.StatusBadRequest)
		return
	}

	// BUG(intentional): req.Name is a *string that stays nil when "name" is
	// omitted from the JSON body; dereferencing it panics (recovered as 500)
	// instead of returning 400.
	name := *req.Name
	if utf8.RuneCountInString(name) > maxNameRunes {
		http.Error(w, "name must be at most 64 characters", http.StatusBadRequest)
		return
	}

	stateMu.Lock()
	nextUserID++
	id := nextUserID
	stateMu.Unlock()

	writeJSON(w, http.StatusCreated, User{
		ID:    id,
		Name:  name,
		Age:   age,
		Email: req.Email,
	})
}

func handleSearch(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	if !query.Has("q") {
		http.Error(w, "missing query parameter q", http.StatusBadRequest)
		return
	}
	q := query.Get("q")

	// BUG(intentional): quadratic O(n^2) scan over q; a long query string
	// makes the handler very slow.
	score := 0
	for i := 0; i < len(q); i++ {
		for j := i + 1; j < len(q); j++ {
			if q[i] == q[j] {
				score++
			}
		}
	}

	writeJSON(w, http.StatusOK, searchResponse{Q: q, Score: score})
}

func handleUpload(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxUploadBytes+1))
	if err != nil {
		http.Error(w, "could not read request body", http.StatusBadRequest)
		return
	}
	if len(data) > maxUploadBytes {
		http.Error(w, "request body too large (max 10 MiB)", http.StatusRequestEntityTooLarge)
		return
	}

	// BUG(intentional): every uploaded body is copied into a package-level
	// slice that is never released, so memory grows without bound.
	// A per-request 64 KiB "session buffer" is retained as well, so the leak is
	// steady and visible above normal GC churn regardless of body size.
	copied := append([]byte(nil), data...)
	session := bytes.Repeat([]byte{0xAB}, sessionBufBytes) // touched => resident
	stateMu.Lock()
	uploadStore = append(uploadStore, copied, session)
	totalStored += int64(len(copied))
	total := totalStored
	stateMu.Unlock()

	writeJSON(w, http.StatusOK, uploadResponse{Stored: total})
}

func handleGetItem(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.Error(w, "id must be an integer", http.StatusBadRequest)
		return
	}

	// BUG(intentional): id is used directly as an index into a fixed array of
	// 100 items without bounds checking; negative ids or ids >= 100 panic with
	// "index out of range" (recovered as 500).
	item := items[id]
	writeJSON(w, http.StatusOK, item)
}
