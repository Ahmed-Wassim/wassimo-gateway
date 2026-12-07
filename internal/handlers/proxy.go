package handlers

import (
	"io"
	"log"
	"net/http"

	"github.com/ahmed-wassim/wassimo-gateway/internal/helpers"
)

type Handler struct {
	CatalogBase      string
	IdentityBase     string
	CartBase         string
	OrderBase        string
	DeliveryBase     string
	NotificationBase string
	Client           *http.Client
}

func (h *Handler) Proxy(w http.ResponseWriter, r *http.Request) {
	h.proxyTo(w, r, h.CatalogBase, false)
}

func (h *Handler) ProxyIdentity(w http.ResponseWriter, r *http.Request) {
	h.proxyTo(w, r, h.IdentityBase, false)
}

func (h *Handler) ProxyCart(w http.ResponseWriter, r *http.Request) {
	h.proxyTo(w, r, h.CartBase, true)
}

func (h *Handler) ProxyOrder(w http.ResponseWriter, r *http.Request) {
	h.proxyTo(w, r, h.OrderBase, true)
}

func (h *Handler) ProxyDelivery(w http.ResponseWriter, r *http.Request) {
	h.proxyTo(w, r, h.DeliveryBase, true)
}

func (h *Handler) ProxyNotification(w http.ResponseWriter, r *http.Request) {
	h.proxyTo(w, r, h.NotificationBase, true)
}

func (h *Handler) proxyTo(w http.ResponseWriter, r *http.Request, base string, forwardUser bool) {
	url := base + r.URL.Path
	if r.URL.RawQuery != "" {
		url += "?" + r.URL.RawQuery
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, url, r.Body)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, `{"error":"internal"}`)
		return
	}

	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}

	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}
	if forwardUser {
		for _, k := range []string{"X-User-Id", "X-User-Roles", "X-User-Permissions", "X-Restaurant-Id"} {
			if v := r.Header.Get(k); v != "" {
				req.Header.Set(k, v)
			}
		}
	}

	if id := helpers.FromContext(r.Context()); id != "" {
		req.Header.Set("X-Request-ID", id)
	}

	resp, err := h.Client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, `{"error":"upstream unavailable"}`)
		return
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		log.Printf("proxy response copy: %v", err)
	}
}
