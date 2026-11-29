// Package config loads runtime settings from environment variables.
package config

import (
	"errors"
	"os"
	"strconv"
)

// Config holds every runtime setting of the server.
type Config struct {
	DatabaseURL string

	// APIAddr serves the panel API and the built panel UI.
	APIAddr string
	// ProxyAddr is the plain-HTTP listener that protected sites point to.
	ProxyAddr string
	// ProxyTLSAddr, when set, enables HTTPS with automatic Let's Encrypt
	// certificates for verified sites (normally ":443").
	ProxyTLSAddr string
	ACMEEmail    string
	ACMECacheDir string

	// PublicProxyHost is shown to users in DNS instructions (IP or hostname).
	PublicProxyHost string
	// StaticDir holds the built panel (frontend/dist). Empty disables it.
	StaticDir string

	// SecureCookies marks the session cookie Secure. Turn off only for local HTTP.
	SecureCookies bool
	// DevAutoVerify marks new sites verified without a DNS check (local dev only).
	DevAutoVerify bool
	// AllowPrivateOrigins lets sites forward to private/loopback origins.
	// Keep false in production: it prevents SSRF into the internal network.
	AllowPrivateOrigins bool
	// ProxyHops is how many trusted proxies sit in front of this server
	// (X-Forwarded-For entries to skip from the right, e.g. 2 for
	// Cloudflare + nginx). 0 ignores forwarding headers, which any client
	// can forge. TRUST_PROXY_HEADERS=true is kept as a shorthand for 1.
	ProxyHops int
}

// Load reads the configuration from the environment.
func Load() (Config, error) {
	c := Config{
		DatabaseURL:         os.Getenv("DATABASE_URL"),
		APIAddr:             env("API_ADDR", ":8080"),
		ProxyAddr:           env("PROXY_ADDR", ":8000"),
		ProxyTLSAddr:        os.Getenv("PROXY_TLS_ADDR"),
		ACMEEmail:           os.Getenv("ACME_EMAIL"),
		ACMECacheDir:        env("ACME_CACHE_DIR", "./acme-cache"),
		PublicProxyHost:     env("PUBLIC_PROXY_HOST", "127.0.0.1"),
		StaticDir:           os.Getenv("STATIC_DIR"),
		SecureCookies:       envBool("SECURE_COOKIES", true),
		DevAutoVerify:       envBool("DEV_AUTO_VERIFY", false),
		AllowPrivateOrigins: envBool("ALLOW_PRIVATE_ORIGINS", false),
	}
	if envBool("TRUST_PROXY_HEADERS", false) {
		c.ProxyHops = 1
	}
	if v := os.Getenv("TRUSTED_PROXY_HOPS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 5 {
			return c, errors.New("TRUSTED_PROXY_HOPS must be a number from 0 to 5")
		}
		c.ProxyHops = n
	}
	if c.DatabaseURL == "" {
		return c, errors.New("DATABASE_URL is required")
	}
	return c, nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v, err := strconv.ParseBool(os.Getenv(key))
	if err != nil {
		return def
	}
	return v
}
