package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed web.html
var ui []byte

var errNotFound = errors.New("not found")

type store interface {
	findUser(context.Context, string) (User, error)
	list(context.Context, principal) ([]Task, error)
	create(context.Context, principal, inputResource) (Task, error)
	delete(context.Context, int, principal) error
	addUser(context.Context, credentials, string) (User, error)
	get(context.Context, int) (Task, error)
	update(context.Context, int, principal, inputResource) (Task, error)
	statistics(context.Context) (map[string]int, error)
}
type app struct {
	store     store
	secret    []byte
	dummyHash string
}

func reply(w http.ResponseWriter, status int, value any) {
	if status != http.StatusNoContent {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(status)
	if status != http.StatusNoContent {
		_ = json.NewEncoder(w).Encode(value)
	}
}
func apiError(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	apiError(w, 401, "Требуется вход или действительный JWT")
}
func forbidden(w http.ResponseWriter) { apiError(w, 403, "Недостаточно прав") }
func internal(w http.ResponseWriter, err error) {
	log.Printf("Внутренняя ошибка: %T", err)
	apiError(w, 500, "Внутренняя ошибка сервиса")
}
func resourceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		apiError(w, 404, "Запись не найдена")
	case errors.Is(err, errForbidden):
		forbidden(w)
	default:
		internal(w, err)
	}
}
func readJSON[T any](w http.ResponseWriter, r *http.Request, target *T) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	decoder.DisallowUnknownFields()
	var value *T
	if err := decoder.Decode(&value); err != nil || value == nil || decoder.Decode(new(any)) != io.EOF {
		apiError(w, 400, "Ожидается один JSON-объект с допустимыми полями")
		return false
	}
	*target = *value
	return true
}
func pathID(w http.ResponseWriter, r *http.Request) (int, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 32)
	if err != nil || id <= 0 {
		apiError(w, 400, "Некорректный ID")
		return 0, false
	}
	return int(id), true
}

func (a app) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui", http.StatusSeeOther) })
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(ui)
	})
	mux.HandleFunc("POST /auth/login", a.login)
	mux.HandleFunc("GET /tasks", a.authenticate(a.list))
	mux.HandleFunc("POST /tasks", a.authenticate(a.create))
	mux.HandleFunc("DELETE /tasks/{id}", a.authenticate(adminOnly(a.delete)))
	mux.HandleFunc("POST /auth/register", a.register)
	mux.HandleFunc("GET /tasks/{id}", a.authenticate(a.get))
	mux.HandleFunc("PUT /tasks/{id}", a.authenticate(a.update))
	mux.HandleFunc("GET /admin/statistics", a.authenticate(adminOnly(a.statistics)))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func main() {
	setup, cleanup, err := openStore()
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()

	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "create-admin" {
			log.Fatal("Использование: go run . [create-admin]")
		}
		if err := setup.createAdmin(); err != nil {
			log.Printf("Не удалось создать администратора: %T", err)
			if errors.Is(err, errDuplicate) {
				log.Print("Логин уже занят")
			}
			cleanup()
			os.Exit(1)
		}
		log.Print("Администратор создан")
		return
	}

	secret := []byte(os.Getenv("JWT_SECRET"))
	if len(secret) < 32 {
		log.Fatal("Задайте JWT_SECRET (не менее 32 байт). См. README.md")
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte("unused-account-placeholder"), bcrypt.DefaultCost)
	if err != nil {
		log.Fatal("Не удалось подготовить проверку паролей")
	}
	a := app{store: setup, secret: secret, dummyHash: string(dummy)}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8092"
	}
	addr := "127.0.0.1:" + port
	srv := http.Server{
		Addr: addr, Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Printf("Интерфейс: http://%s/ui", addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Print(err)
	}
}
