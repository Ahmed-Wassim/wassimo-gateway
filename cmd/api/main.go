package main

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/ahmed-wassim/wassimo-gateway/internal/config"
	"github.com/ahmed-wassim/wassimo-gateway/internal/handlers"
	"github.com/ahmed-wassim/wassimo-gateway/internal/helpers"
	"github.com/ahmed-wassim/wassimo-gateway/internal/jwt"
	"github.com/google/uuid"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	client := &http.Client{Timeout: 5 * time.Second}

	h := &handlers.Handler{
		CatalogBase:      cfg.CATALOG_SERVICE_URL,
		IdentityBase:     cfg.IDENTITY_SERVICE_URL,
		CartBase:         cfg.CART_SERVICE_URL,
		OrderBase:        cfg.ORDER_SERVICE_URL,
		DeliveryBase:     cfg.DELIVERY_SERVICE_URL,
		NotificationBase: cfg.NOTIFICATION_SERVICE_URL,
		Client:           client,
	}

	pub, err := jwt.LoadPublicKey(cfg.JWT_PUBLIC_KEY)
	if err != nil {
		log.Fatalf("jwt public key: %v", err)
	}

	requireAuth := handlers.RequireAuth(pub, jwt.VerifierConfig{
		Issuer:   cfg.JWT_ISSUER,
		Audience: strings.Split(cfg.JWT_AUDIENCE, ","),
		Kid:      cfg.JWT_KID,
		Leeway:   30 * time.Second,
	})

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	mux.HandleFunc("/restaurants", h.Proxy)
	mux.HandleFunc("/restaurants/", h.Proxy)
	mux.HandleFunc("/branches/", h.Proxy)
	mux.HandleFunc("/categories/", h.Proxy)
	mux.HandleFunc("/items/", h.Proxy)
	mux.HandleFunc("/rates", h.ProxyOrder)
	mux.Handle("/pay-options", requireAuth(http.HandlerFunc(h.ProxyOrder)))

	mux.HandleFunc("/v1/auth/register", h.ProxyIdentity)
	mux.HandleFunc("/v1/auth/login", h.ProxyIdentity)
	mux.HandleFunc("/v1/auth/refresh", h.ProxyIdentity)

	mux.Handle("/v1/auth/me", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/auth/logout", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/auth/logout-all", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/auth/tokens", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/auth/tokens/", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/auth/password/change", requireAuth(http.HandlerFunc(h.ProxyIdentity)))

	mux.Handle("/v1/users", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/users/", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/roles", requireAuth(http.HandlerFunc(h.ProxyIdentity)))
	mux.Handle("/v1/permissions", requireAuth(http.HandlerFunc(h.ProxyIdentity)))

	mux.Handle("/cart", requireAuth(http.HandlerFunc(h.ProxyCart)))
	mux.Handle("/cart/", requireAuth(http.HandlerFunc(h.ProxyCart)))

	mux.Handle("/orders", requireAuth(http.HandlerFunc(h.ProxyOrder)))
	mux.Handle("/orders/", requireAuth(http.HandlerFunc(h.ProxyOrder)))

	mux.Handle("/restaurant/orders", requireAuth(http.HandlerFunc(h.ProxyOrder)))
	mux.Handle("/restaurant/orders/", requireAuth(http.HandlerFunc(h.ProxyOrder)))

	mux.Handle("/deliveries", requireAuth(http.HandlerFunc(h.ProxyDelivery)))
	mux.Handle("/deliveries/", requireAuth(http.HandlerFunc(h.ProxyDelivery)))

	mux.Handle("/notifications", requireAuth(http.HandlerFunc(h.ProxyNotification)))
	mux.Handle("/notifications/", requireAuth(http.HandlerFunc(h.ProxyNotification)))
	mux.Handle("/restaurant/notifications", requireAuth(http.HandlerFunc(h.ProxyNotification)))
	mux.Handle("/restaurant/notifications/", requireAuth(http.HandlerFunc(h.ProxyNotification)))

	wsProxy, err := handlers.NewWSNotificationProxy(cfg.NOTIFICATION_SERVICE_URL, pub, jwt.VerifierConfig{
		Issuer:   cfg.JWT_ISSUER,
		Audience: strings.Split(cfg.JWT_AUDIENCE, ","),
		Kid:      cfg.JWT_KID,
		Leeway:   30 * time.Second,
	})
	if err != nil {
		log.Fatalf("ws proxy: %v", err)
	}
	mux.Handle("/ws/notifications", wsProxy)
	mux.Handle("/ws/restaurant/notifications", wsProxy)

	mux.HandleFunc("/identity/ready", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = "/v1/ready"
		h.ProxyIdentity(w, r)
	})

	log.Printf("gateway listening on :%s  catalog=%s  identity=%s  cart=%s  order=%s  delivery=%s  notification=%s",
		cfg.PORT, cfg.CATALOG_SERVICE_URL, cfg.IDENTITY_SERVICE_URL, cfg.CART_SERVICE_URL, cfg.ORDER_SERVICE_URL, cfg.DELIVERY_SERVICE_URL, cfg.NOTIFICATION_SERVICE_URL)

	if err := http.ListenAndServe(":"+cfg.PORT, requestID(mux)); err != nil {
		log.Fatal("server is down ", err)
	}
}

func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" {
			id = uuid.NewString()
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(helpers.WithID(r.Context(), id)))
	})
}
