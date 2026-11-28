package rules

import (
	"encoding/json"
	"fmt"

	"custom-proxy/service/assets"
)

type AIPack struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	DomainSuffixes []string `json:"domain_suffixes"`
	Domains        []string `json:"domains"`
	HealthCheckURL string   `json:"health_check_url"`
}

type aiPacksFile struct {
	Version int      `json:"version"`
	Packs   []AIPack `json:"packs"`
}

func LoadBuiltinAIPacks() ([]AIPack, error) {
	var f aiPacksFile
	if err := json.Unmarshal(assets.AIPacksJSON, &f); err != nil {
		return nil, fmt.Errorf("parse embedded ai_packs.json: %w", err)
	}
	return f.Packs, nil
}

func FindAIPack(packs []AIPack, id string) (AIPack, bool) {
	for _, p := range packs {
		if p.ID == id {
			return p, true
		}
	}
	return AIPack{}, false
}
