package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func apiRequest(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func expect(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("HTTP %d, want %d: %s", w.Code, status, w.Body.String())
	}
}
func loginAs(t *testing.T, h http.Handler, username, password string) string {
	t.Helper()
	body, err := json.Marshal(credentials{Username: username, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	response := apiRequest(h, "POST", "/auth/login", "", string(body))
	expect(t, response, 200)
	var result struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Token == "" {
		t.Fatal("empty access token")
	}
	return result.Token
}

func TestPostgresAccess(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL for the PostgreSQL integration test")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid TEST_DATABASE_URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	root := sql.OpenDB(stdlib.GetConnector(*config))
	defer root.Close()
	schema := fmt.Sprintf("week14_test_%d", time.Now().UnixNano())
	if _, err := root.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := root.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	config.RuntimeParams["search_path"] = schema
	db := sql.OpenDB(stdlib.GetConnector(*config))
	defer db.Close()
	initSQL, err := os.ReadFile("sql/init.sql")
	if err != nil {
		t.Fatal(err)
	}
	// SQL initialisation contains multiple statements, so use a simple protocol session.
	setupConfig := config.Copy()
	setupConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	setup := sql.OpenDB(stdlib.GetConnector(*setupConfig))
	_, err = setup.ExecContext(ctx, string(initSQL))
	_ = setup.Close()
	if err != nil {
		t.Fatal(err)
	}

	s := &pgStore{db: db}
	admin, err := s.addUser(ctx, credentials{"admin14", "week14-admin-pass"}, roleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	a := app{store: s, secret: []byte("test-only-secret-32-bytes-minimum")}
	h := a.routes()
	one := "{\"username\":\"student1\",\"password\":\"week14-user-pass\"}"
	two := "{\"username\":\"student2\",\"password\":\"week14-user-pass\"}"
	expect(t, apiRequest(h, "POST", "/auth/register", "", "{\"username\":\"student1\",\"password\":\"week14-user-pass\",\"role\":\"admin\"}"), 400)
	expect(t, apiRequest(h, "POST", "/auth/register", "", one), 201)
	expect(t, apiRequest(h, "POST", "/auth/register", "", one), 409)
	expect(t, apiRequest(h, "POST", "/auth/register", "", two), 201)
	owner := loginAs(t, h, "student1", "week14-user-pass")
	stranger := loginAs(t, h, "student2", "week14-user-pass")
	elevated := loginAs(t, h, admin.Username, "week14-admin-pass")
	const path = "/tasks"
	expect(t, apiRequest(h, "GET", path, "", ""), 401)
	response := apiRequest(h, "POST", path, owner, "{\"title\":\"Test\",\"description\":\"Example\"}")
	expect(t, response, 201)
	var created Task
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID < 1 || created.OwnerID == admin.ID {
		t.Fatal(created)
	}
	id := path + "/" + strconv.Itoa(created.ID)
	expect(t, apiRequest(h, "GET", id, owner, ""), 200)
	expect(t, apiRequest(h, "GET", id, stranger, ""), 403)
	expect(t, apiRequest(h, "GET", id, elevated, ""), 200)
	list := apiRequest(h, "GET", path, stranger, "")
	expect(t, list, 200)
	if strings.TrimSpace(list.Body.String()) != "[]" {
		t.Fatal("stranger received records")
	}
	expect(t, apiRequest(h, "PUT", id, stranger, "{\"status\":\"completed\"}"), 403)
	expect(t, apiRequest(h, "PUT", id, owner, "{\"status\":\"completed\"}"), 200)
	expect(t, apiRequest(h, "PUT", id, elevated, "{\"status\":\"completed\"}"), 200)
	expect(t, apiRequest(h, "DELETE", id, stranger, ""), 403)
	expect(t, apiRequest(h, "GET", "/admin/statistics", owner, ""), 403)
	expect(t, apiRequest(h, "GET", "/admin/statistics", elevated, ""), 200)
	expect(t, apiRequest(h, "DELETE", id, owner, ""), 403)
	expect(t, apiRequest(h, "DELETE", id, elevated, ""), 204)
	expect(t, apiRequest(h, "GET", id, owner, ""), 404)
}
