// The Vulnerability data page: pick which feeds to download, update them
// with live progress, or remove one.

package web

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/auth"
	"github.com/nuqs-org/nuqs/internal/tools"
)

// dataView is what data.html and data_feeds.html show.
type dataView struct {
	Feeds   []tools.FeedRow
	Job     tools.FeedJob
	CanEdit bool   // admins, or anyone without accounts
	Error   string // what went wrong with the last button press
	HasKey  bool   // NVD_API_KEY is set, so downloads are fast
}

func (h *Handler) dataView(r *http.Request, msg string) (dataView, error) {
	rows, err := h.Updates.Feeds()
	if err != nil {
		return dataView{}, err
	}
	return dataView{Feeds: rows, Job: h.Updates.Job(), CanEdit: h.canEditData(r), Error: msg,
		HasKey: strings.TrimSpace(os.Getenv("NVD_API_KEY")) != ""}, nil
}

// canEditData says whether this person may change the data. With accounts
// only admins can, since everyone's scans use it.
func (h *Handler) canEditData(r *http.Request) bool {
	if h.Auth == nil {
		return true
	}
	p, ok := auth.PrincipalFromContext(r.Context())
	return ok && p.IsAdmin()
}

func (h *Handler) dataPage(w http.ResponseWriter, r *http.Request) {
	v, err := h.dataView(r, "")
	if err != nil {
		http.Error(w, "Couldn't read the data settings: "+err.Error(), http.StatusInternalServerError)
		return
	}
	h.render(w, r, "data.html", page{Title: "Vulnerability data", Nav: "data", Crumbs: []crumb{{Label: "Vulnerability data"}}, Data: v})
}

func (h *Handler) dataPartial(w http.ResponseWriter, r *http.Request) {
	h.writeData(w, r, http.StatusOK, "")
}

// writeData answers with the feeds table, for htmx.
func (h *Handler) writeData(w http.ResponseWriter, r *http.Request, status int, msg string) {
	v, err := h.dataView(r, msg)
	if err != nil {
		http.Error(w, "Couldn't read the data settings.", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := h.parts.ExecuteTemplate(&buf, "data_feeds.html", v); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// dataAllowed checks a button press: same origin, and allowed to edit.
func (h *Handler) dataAllowed(w http.ResponseWriter, r *http.Request) bool {
	if !h.sameOrigin(r) {
		http.Error(w, "Open the data page on this server.", http.StatusForbidden)
		return false
	}
	if !h.canEditData(r) {
		http.Error(w, "Only admins can change the vulnerability data.", http.StatusForbidden)
		return false
	}
	return parseLimitedForm(w, r)
}

// dataPick saves the picked feeds, and starts an update if asked.
func (h *Handler) dataPick(w http.ResponseWriter, r *http.Request) {
	if !h.dataAllowed(w, r) {
		return
	}
	c := advisory.Choice{}
	for _, id := range r.Form["feed"] {
		if _, ok := advisory.FeedByID(id); ok {
			c[id] = true
		}
	}
	if err := h.Updates.Pick(c); err != nil {
		h.writeData(w, r, http.StatusInternalServerError, "Couldn't save: "+err.Error())
		return
	}
	if r.FormValue("then") == "update" {
		if err := h.Updates.Start(nil); err != nil {
			h.writeData(w, r, statusFor(err), err.Error())
			return
		}
	}
	h.writeData(w, r, http.StatusOK, "")
}

// dataUpdate updates one feed, or every picked one.
func (h *Handler) dataUpdate(w http.ResponseWriter, r *http.Request) {
	if !h.dataAllowed(w, r) {
		return
	}
	var only []string
	if id := strings.TrimSpace(r.FormValue("only")); id != "" {
		only = []string{id}
	}
	if err := h.Updates.Start(only); err != nil {
		h.writeData(w, r, statusFor(err), err.Error())
		return
	}
	h.writeData(w, r, http.StatusOK, "")
}

func (h *Handler) dataStop(w http.ResponseWriter, r *http.Request) {
	if !h.dataAllowed(w, r) {
		return
	}
	h.Updates.Stop()
	h.writeData(w, r, http.StatusOK, "")
}

func (h *Handler) dataRemove(w http.ResponseWriter, r *http.Request) {
	if !h.dataAllowed(w, r) {
		return
	}
	if err := h.Updates.Remove(r.FormValue("remove")); err != nil {
		h.writeData(w, r, statusFor(err), err.Error())
		return
	}
	h.writeData(w, r, http.StatusOK, "")
}

func statusFor(err error) int {
	if errors.Is(err, tools.ErrUpdating) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}
