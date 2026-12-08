package middleware

import (
	"net/http"

	"github.com/ahmed-wassim/wassimo-gateway/internal/helpers"
	"github.com/google/uuid"
)

func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := uuid.NewString()
		r.Header.Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(helpers.WithID(r.Context(), id)))
	})
}
