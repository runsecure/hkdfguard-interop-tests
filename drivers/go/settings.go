package main

import (
	"errors"
	"os"

	"github.com/hashicorp/vault/api"
)

// vaultClient is a client for the Vault server HKDFGUARD_TEST_VAULT_ADDR names (else
// defaultAddress), trusting the CA HKDFGUARD_TEST_VAULT_CACERT names, if any, and authenticated with
// HKDFGUARD_TEST_VAULT_TOKEN. VAULT_* variables are ignored: the client is configured from these alone.
func vaultClient(defaultAddress string, disableRedirects bool) (*api.Client, error) {
	token, err := setting("HKDFGUARD_TEST_VAULT_TOKEN")
	if err != nil {
		return nil, err
	}
	cfg := api.DefaultConfig()
	if cfg.Error != nil {
		return nil, cfg.Error
	}
	cfg.Address = defaultAddress
	if address := os.Getenv("HKDFGUARD_TEST_VAULT_ADDR"); address != "" {
		cfg.Address = address
	}
	cfg.DisableRedirects = disableRedirects
	if ca := os.Getenv("HKDFGUARD_TEST_VAULT_CACERT"); ca != "" {
		if err := cfg.ConfigureTLS(&api.TLSConfig{CACert: ca}); err != nil {
			return nil, err
		}
	}
	client, err := api.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	client.SetToken(token)
	return client, nil
}

func setting(name string) (string, error) {
	if value := os.Getenv(name); value != "" {
		return value, nil
	}
	return "", errors.New(name + " is not set")
}
