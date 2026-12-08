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

var userHeaders = [...]string{
	"X-User-Id",
	"X-User-Roles",
	"X-User-Permissions",
	"X-Restaurant-Id",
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

	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		req.Header.Set("Authorization", auth)
	}

	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}
	if forwardUser {
		for _, key := range userHeaders {
			if value := r.Header.Get(key); value != "" {
				req.Header.Set(key, value)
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

	if contentType := resp.Header.Get("Content-Type"); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		log.Printf("proxy response copy: %v", err)
	}
}
