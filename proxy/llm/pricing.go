package llm

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed prices.yaml
var pricesYAML []byte

// Price is USD per 1M tokens.
type Price struct {
	Input        float64 `yaml:"input"`
	Output       float64 `yaml:"output"`
	CachedInput  float64 `yaml:"cached_input"`
	CacheRead    float64 `yaml:"cache_read"`
	CacheWrite5m float64 `yaml:"cache_write_5m"`
	CacheWrite1h float64 `yaml:"cache_write_1h"`
	FastInput    float64 `yaml:"fast_input"`
	FastOutput   float64 `yaml:"fast_output"`

	LongThreshold    int64   `yaml:"long_threshold"`
	LongInput        float64 `yaml:"long_input"`
	LongOutput       float64 `yaml:"long_output"`
	LongCacheRead    float64 `yaml:"long_cache_read"`
	LongCacheWrite5m float64 `yaml:"long_cache_write_5m"`
	LongCacheWrite1h float64 `yaml:"long_cache_write_1h"`
}

type table struct {
	Version   string `yaml:"version"`
	Anthropic struct {
		USGeo  float64          `yaml:"us_geo_multiplier"`
		Models map[string]Price `yaml:"models"`
	} `yaml:"anthropic"`
	OpenAI struct {
		Models map[string]Price `yaml:"models"`
	} `yaml:"openai"`
}

var (
	loadOnce sync.Once
	prices   table
	loadErr  error
)

func load() {
	dec := yaml.NewDecoder(strings.NewReader(string(pricesYAML)))
	dec.KnownFields(true)
	loadErr = dec.Decode(&prices)
}

// PriceVersion is the as-of date of the embedded price table.
func PriceVersion() string {
	loadOnce.Do(load)
	return prices.Version
}

var dateSuffix = regexp.MustCompile(`-(\d{8}|\d{4}-\d{2}-\d{2})$`)

// lookup finds a model's price: exact id, then without a date suffix, then
// without a "vendor/" prefix (OpenRouter style).
func lookup(models map[string]Price, model string) (Price, string, bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	cands := []string{m, dateSuffix.ReplaceAllString(m, "")}
	if i := strings.LastIndexByte(m, '/'); i >= 0 {
		s := m[i+1:]
		cands = append(cands, s, dateSuffix.ReplaceAllString(s, ""))
	}
	for _, c := range cands {
		if p, ok := models[c]; ok {
			return p, c, true
		}
	}
	return Price{}, "", false
}

// Cost is a priced usage.
type Cost struct {
	USD     float64 `json:"usd"`
	Known   bool    `json:"known"`
	PriceID string  `json:"price_id,omitempty"` // matched model id in the table
	Basis   string  `json:"basis,omitempty"`    // list | estimate | subscription | local | unknown
	Note    string  `json:"note,omitempty"`
	Version string  `json:"price_version,omitempty"`
}

// Price computes the cost of one call.
func PriceCall(provider, model string, u Usage) Cost {
	loadOnce.Do(load)
	c := Cost{Version: prices.Version, Basis: "unknown"}
	if loadErr != nil {
		c.Note = "price table failed to load: " + loadErr.Error()
		return c
	}
	if model == "" {
		c.Note = "model unknown"
		return c
	}
	switch provider {
	case "ollama", "local":
		c.Known, c.Basis, c.Note = true, "local", "local model, no per-token charge"
		return c
	case "github-copilot":
		c.Basis, c.Note = "subscription", "GitHub Copilot is billed per seat/premium request, not per token"
		return c
	case "cursor":
		c.Basis, c.Note = "subscription", "Cursor is billed by subscription"
		return c
	}
	family := "openai"
	if strings.Contains(strings.ToLower(model), "claude") || provider == "anthropic" {
		family = "anthropic"
	}
	if family == "anthropic" {
		p, id, ok := lookup(prices.Anthropic.Models, model)
		if !ok {
			c.Note = "no price for model " + model
			return c
		}
		c.PriceID = id
		in, out, rd, w5, w1 := p.Input, p.Output, p.CacheRead, p.CacheWrite5m, p.CacheWrite1h
		if p.LongThreshold > 0 && u.PromptTokens() > p.LongThreshold {
			in, out, rd, w5, w1 = p.LongInput, p.LongOutput, p.LongCacheRead, p.LongCacheWrite5m, p.LongCacheWrite1h
			c.Note = fmt.Sprintf("long-prompt tier (> %d tokens)", p.LongThreshold)
		}
		if u.Speed == "fast" && p.FastInput > 0 {
			// Cache multipliers apply on top of fast-mode prices.
			k := p.FastInput / p.Input
			in, out, rd, w5, w1 = p.FastInput, p.FastOutput, rd*k, w5*k, w1*k
			c.Note = strings.TrimPrefix(c.Note+"; fast mode", "; ")
		}
		w5n, w1n := u.CacheWrite5m, u.CacheWrite1h
		if w5n+w1n == 0 {
			w5n = u.CacheWrite // no breakdown: assume the 5-minute cache
		}
		usd := (float64(u.Input)*in + float64(u.Output)*out + float64(u.CacheRead)*rd + float64(w5n)*w5 + float64(w1n)*w1) / 1e6
		if strings.EqualFold(u.Geo, "us") && prices.Anthropic.USGeo > 0 {
			usd *= prices.Anthropic.USGeo
			c.Note = strings.TrimPrefix(c.Note+"; US inference geo x1.1", "; ")
		}
		c.USD, c.Known, c.Basis = usd, true, "list"
		if provider != "anthropic" {
			c.Basis, c.Note = "estimate", strings.TrimPrefix(c.Note+"; priced at Anthropic first-party list rates", "; ")
		}
		return c
	}
	p, id, ok := lookup(prices.OpenAI.Models, model)
	if !ok {
		c.Note = "no price for model " + model
		return c
	}
	c.PriceID = id
	cached := p.CachedInput
	if cached == 0 {
		cached = p.Input
	}
	c.USD = (float64(u.Input)*p.Input + float64(u.CacheRead)*cached + float64(u.Output)*p.Output) / 1e6
	c.Known, c.Basis = true, "list"
	if provider != "openai" {
		c.Basis, c.Note = "estimate", "priced at OpenAI list rates"
	}
	if u.PromptTokens() > 272000 {
		c.Note = strings.TrimPrefix(c.Note+"; prompt over 272K tokens: long-context rates may apply (not modelled)", "; ")
	}
	return c
}
