package handlers

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/ahmed-wassim/wassimo-gateway/internal/helpers"
	"github.com/ahmed-wassim/wassimo-gateway/internal/jwt"
)

func NewWSNotificationProxy(notificationBase string, pub ed25519.PublicKey, vcfg jwt.VerifierConfig) (http.Handler, error) {
	target, err := url.Parse(notificationBase)
	if err != nil {
		return nil, err
	}
	forwardedHeaders := []string{"X-User-Id", "X-User-Roles", "X-User-Permissions", "X-Restaurant-Id", "X-Request-ID"}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			for _, key := range forwardedHeaders {
				if value := pr.In.Header.Get(key); value != "" {
					pr.Out.Header.Set(key, value)
				}
			}
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-User-Id")
		r.Header.Del("X-User-Roles")
		r.Header.Del("X-User-Permissions")
		r.Header.Del("X-Restaurant-Id")

		token := r.URL.Query().Get("token")
		claims, err := jwt.VerifyToken(pub, vcfg, token)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, `{"error":"invalid or expired token"}`)
			return
		}

		r.Header.Set("X-User-Id", claims.Sub)
		r.Header.Set("X-User-Roles", strings.Join(claims.Roles, ","))
		r.Header.Set("X-User-Permissions", strings.Join(claims.Permissions, ","))
		if id := helpers.FromContext(r.Context()); id != "" {
			r.Header.Set("X-Request-ID", id)
		}
		if claims.RestaurantID > 0 {
			r.Header.Set("X-Restaurant-Id", strconv.FormatInt(claims.RestaurantID, 10))
		}

		q := r.URL.Query()
		q.Del("token")
		r.URL.RawQuery = q.Encode()

		proxy.ServeHTTP(w, r)
	}), nil
}
