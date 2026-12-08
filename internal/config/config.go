package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/caarlos0/env/v11"
	"github.com/joho/godotenv"
)

type Config struct {
	PORT                     string `env:"PORT" envDefault:"8080"`
	CATALOG_SERVICE_URL      string `env:"CATALOG_SERVICE_URL,required,notEmpty"`
	IDENTITY_SERVICE_URL     string `env:"IDENTITY_SERVICE_URL,required,notEmpty"`
	CART_SERVICE_URL         string `env:"CART_SERVICE_URL,required,notEmpty"`
	ORDER_SERVICE_URL        string `env:"ORDER_SERVICE_URL,required,notEmpty"`
	DELIVERY_SERVICE_URL     string `env:"DELIVERY_SERVICE_URL,required,notEmpty"`
	NOTIFICATION_SERVICE_URL string `env:"NOTIFICATION_SERVICE_URL,required,notEmpty"`
	ENV                      string `env:"ENV" envDefault:"development"`
	JWT_PUBLIC_KEY           string `env:"JWT_PUBLIC_KEY,required,notEmpty"`
	JWT_ISSUER               string `env:"JWT_ISSUER,required,notEmpty"`
	JWT_AUDIENCE             string `env:"JWT_AUDIENCE,required,notEmpty"`
	JWT_KID                  string `env:"JWT_KID"`
}

func Load() (*Config, error) {
	if os.Getenv("ENV") != "prod" {
		if err := godotenv.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}
