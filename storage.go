package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"
)

type pgStore struct{ db *sql.DB }

func openStore() (*pgStore, func(), error) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		return nil, nil, errors.New("задайте DATABASE_URL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, nil, errors.New("некорректный DATABASE_URL")
	}
	db.SetMaxOpenConns(12)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if db.PingContext(ctx) != nil {
		_ = db.Close()
		return nil, nil, errors.New("PostgreSQL недоступен: проверьте DATABASE_URL и запуск сервера")
	}
	return &pgStore{db}, func() { _ = db.Close() }, nil
}

func (s *pgStore) findUser(ctx context.Context, username string) (User, error) {
	var user User
	err := s.db.QueryRowContext(ctx, "SELECT id, username, password_hash, role FROM users WHERE username=$1", username).Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role)
	return user, mapMissing(err)
}

var errDuplicate = errors.New("duplicate username")

func (s *pgStore) addUser(ctx context.Context, c credentials, role string) (User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(c.Password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, err
	}
	user := User{Username: c.Username, Role: role}
	err = s.db.QueryRowContext(ctx, "INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3) RETURNING id", c.Username, string(hash), role).Scan(&user.ID)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return User{}, errDuplicate
	}
	return user, err
}

func (s *pgStore) createAdmin() error {
	c := credentials{Username: strings.TrimSpace(os.Getenv("ADMIN_USERNAME")), Password: os.Getenv("ADMIN_PASSWORD")}
	if !validCredentials(c) {
		return errors.New("задайте корректные ADMIN_USERNAME и ADMIN_PASSWORD")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := s.addUser(ctx, c, roleAdmin)
	return err
}

func (a app) register(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if !readJSON(w, r, &c) {
		return
	}
	c.Username = strings.TrimSpace(c.Username)
	if !validCredentials(c) {
		apiError(w, 400, "Логин: 3–100 латинских букв, цифр, точек, дефисов или подчёркиваний. Пароль: 8–72 байта.")
		return
	}
	user, err := a.store.addUser(r.Context(), c, roleUser)
	if errors.Is(err, errDuplicate) {
		apiError(w, 409, "Логин уже занят")
		return
	}
	if err != nil {
		internal(w, err)
		return
	}
	reply(w, 201, map[string]any{"id": user.ID, "username": user.Username, "role": user.Role})
}

func mapMissing(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	}
	return err
}

type scanner interface{ Scan(...any) error }

const columns = "id,title,description,status,user_id"

func scanResource(row scanner) (Task, error) {
	var value Task
	err := row.Scan(&value.ID, &value.Title, &value.Description, &value.Status, &value.OwnerID)
	return value, mapMissing(err)
}

func (s *pgStore) list(ctx context.Context, user principal) ([]Task, error) {
	query := "SELECT " + columns + " FROM tasks"
	var params []any
	if user.Role != roleAdmin {
		query += " WHERE user_id=$1"
		params = append(params, user.ID)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY id", params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Task{}
	for rows.Next() {
		item, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *pgStore) create(ctx context.Context, user principal, value inputResource) (Task, error) {
	return scanResource(s.db.QueryRowContext(ctx, "INSERT INTO tasks(title,description,status,user_id) VALUES($1,$2,$3,$4) RETURNING "+columns, value.Title, value.Description, value.Status, user.ID))
}
func (s *pgStore) get(ctx context.Context, id int) (Task, error) {
	return scanResource(s.db.QueryRowContext(ctx, "SELECT "+columns+" FROM tasks WHERE id=$1", id))
}
func (s *pgStore) update(ctx context.Context, id int, user principal, value inputResource) (Task, error) {
	item, err := s.get(ctx, id)
	if err != nil {
		return Task{}, err
	}
	if !mayUpdate(user, item.OwnerID) {
		return Task{}, errForbidden
	}
	return scanResource(s.db.QueryRowContext(ctx, "UPDATE tasks SET status=$1 WHERE id=$2 AND user_id=$3 RETURNING "+columns, value.Status, id, item.OwnerID))
}
func (s *pgStore) delete(ctx context.Context, id int, user principal) error {
	item, err := s.get(ctx, id)
	if err != nil {
		return err
	}
	if !mayDelete(user, item.OwnerID) {
		return errForbidden
	}
	result, err := s.db.ExecContext(ctx, "DELETE FROM tasks WHERE id=$1 AND user_id=$2", id, item.OwnerID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errNotFound
	}
	return nil
}
func (s *pgStore) statistics(ctx context.Context) (map[string]int, error) {
	var users, records, completed int
	err := s.db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM tasks), (SELECT COUNT(*) FROM tasks WHERE status='completed')").Scan(&users, &records, &completed)
	return map[string]int{"users": users, "tasks": records, "completed": completed}, err
}
