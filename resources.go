package main

import (
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"
)

var errForbidden = errors.New("forbidden")

type Task struct {
	ID          int    `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	OwnerID     int    `json:"user_id"`
	Status      string `json:"status"`
}
type inputResource struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

func validText(value *string, max int, required bool) bool {
	*value = strings.TrimSpace(*value)
	return (!required || *value != "") && !strings.ContainsRune(*value, 0) && utf8.RuneCountInString(*value) <= max
}

func (a app) list(w http.ResponseWriter, r *http.Request) {
	rows, err := a.store.list(r.Context(), currentUser(r))
	if err != nil {
		resourceError(w, err)
		return
	}
	reply(w, 200, rows)
}

func (a app) create(w http.ResponseWriter, r *http.Request) {
	var input inputResource
	if !readJSON(w, r, &input) {
		return
	}
	if !validateResource(w, &input, true) {
		return
	}

	item, err := a.store.create(r.Context(), currentUser(r), input)
	if err != nil {
		resourceError(w, err)
		return
	}
	reply(w, 201, item)
}

func validateResource(w http.ResponseWriter, value *inputResource, create bool) bool {
	if !validText(&value.Title, 150, true) || !validText(&value.Description, 10000, false) {
		apiError(w, 400, "Проверьте название и текст записи")
		return false
	}
	if value.Status == "" && create {
		value.Status = "new"
	}
	if !validStatus(value.Status) {
		apiError(w, 400, "Допустимые статусы: new, in_progress, completed")
		return false
	}
	return true
}

func (a app) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := a.store.delete(r.Context(), id, currentUser(r)); err != nil {
		resourceError(w, err)
		return
	}
	reply(w, 204, nil)
}

func (a app) get(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	item, err := a.store.get(r.Context(), id)
	if err != nil {
		resourceError(w, err)
		return
	}
	user := currentUser(r)
	if user.ID != item.OwnerID && user.Role != roleAdmin {
		forbidden(w)
		return
	}
	reply(w, 200, item)
}

func (a app) update(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	user := currentUser(r)
	existing, err := a.store.get(r.Context(), id)
	if err != nil {
		resourceError(w, err)
		return
	}
	if !mayUpdate(user, existing.OwnerID) {
		forbidden(w)
		return
	}

	var change struct {
		Status string `json:"status"`
	}
	if !readJSON(w, r, &change) {
		return
	}
	if !validStatus(change.Status) {
		apiError(w, 400, "Допустимые статусы: new, in_progress, completed")
		return
	}
	input := inputResource{Status: change.Status}
	item, err := a.store.update(r.Context(), id, user, input)
	if err != nil {
		resourceError(w, err)
		return
	}
	reply(w, 200, item)
}

func (a app) statistics(w http.ResponseWriter, r *http.Request) {
	stats, err := a.store.statistics(r.Context())
	if err != nil {
		internal(w, err)
		return
	}
	reply(w, 200, stats)
}

func mayUpdate(user principal, owner int) bool { return user.Role == roleAdmin || user.ID == owner }
func mayDelete(user principal, owner int) bool { return user.Role == roleAdmin }

func validStatus(status string) bool {
	return status == "new" || status == "in_progress" || status == "completed"
}
