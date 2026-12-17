package openapi

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"

	"hanzo.ai/cloud/sdk/spec"
	"zap-proto.io/zip"
)

// CapabilitiesPath is the canonical first-party capability discovery endpoint
// under the /v1/<svc> namespace (HIP-0119 / HIP-0128).
const CapabilitiesPath = "/v1/platform/capabilities"

// CapabilitiesAPIVersion is the wire contract version returned by
// GET /v1/platform/capabilities.
const CapabilitiesAPIVersion = "1"

// Placement modes supported by Hanzo Cloud deployments.
const (
	PlacementCloud     = "cloud"
	PlacementHybrid    = "hybrid"
	PlacementPrivate   = "private"
	PlacementSovereign = "sovereign"
)

// Closed-vocabulary machine-readable reason codes emitted when a capability is
// unavailable. Raw error strings, URLs, ports, hostnames, and credentials are
// never placed in Reason.
const (
	ReasonNotConfigured       = "not_configured"
	ReasonDisabledByPlacement = "disabled_by_placement"
	ReasonAirgapped           = "airgapped"
	ReasonLocalOnly           = "local_only"
	ReasonUnavailable         = "unavailable"
)

// CapabilityStatus describes one capability's live availability and transport
// characteristics without disclosing internal topology or credentials.
type CapabilityStatus struct {
	// Available reports whether this capability can currently serve requests in
	// this deployment and placement mode.
	Available bool `json:"available"`
	// Streaming reports whether any published operation for this capability
	// streams responses (SSE, WebSocket, or streaming completion).
	Streaming bool `json:"streaming,omitempty"`
	// Reason is a closed-vocabulary reason code when Available is false
	// (not_configured, disabled_by_placement, airgapped, local_only, or
	// unavailable).
	Reason string `json:"reason,omitempty"`
}

// CapabilitiesDocument is the JSON body answered by GET /v1/platform/capabilities.
type CapabilitiesDocument struct {
	// APIVersion is the API contract version ("1").
	APIVersion string `json:"api_version"`
	// Placement is the effective deployment placement mode: cloud, hybrid,
	// private, or sovereign.
	Placement string `json:"placement"`
	// Capabilities maps each capability name to its dynamically derived
	// availability status.
	Capabilities map[string]CapabilityStatus `json:"capabilities"`
}

// PlacementConfig carries deployment placement and egress-isolation flags read
// from the environment.
type PlacementConfig struct {
	// Placement is the requested placement mode (HANZO_PLACEMENT): cloud,
	// hybrid, private, or sovereign.
	Placement string
	// Airgapped (HANZO_AIRGAPPED) forbids all external network egress and forces
	// sovereign placement.
	Airgapped bool
	// LocalOnly (HANZO_LOCAL_ONLY) forbids external cloud egress and clamps
	// cloud/hybrid placement to private.
	LocalOnly bool
}

// PlacementFromEnv reads HANZO_PLACEMENT, HANZO_AIRGAPPED, and HANZO_LOCAL_ONLY
// from the process environment.
func PlacementFromEnv() PlacementConfig {
	return PlacementConfig{
		Placement: strings.TrimSpace(os.Getenv("HANZO_PLACEMENT")),
		Airgapped: envBool(os.Getenv("HANZO_AIRGAPPED")),
		LocalOnly: envBool(os.Getenv("HANZO_LOCAL_ONLY")),
	}
}

// EffectivePlacement returns the normalized, closed-set placement mode.
// Unknown or arbitrary strings are never echoed; more restrictive isolation
// flags (Airgapped, LocalOnly) always take precedence over permissive placement
// values.
func (p PlacementConfig) EffectivePlacement() string {
	if p.Airgapped {
		return PlacementSovereign
	}
	norm := strings.ToLower(strings.TrimSpace(p.Placement))
	switch norm {
	case PlacementCloud, PlacementHybrid, PlacementPrivate, PlacementSovereign:
	default:
		if p.LocalOnly {
			return PlacementPrivate
		}
		return PlacementCloud
	}
	if p.LocalOnly && (norm == PlacementCloud || norm == PlacementHybrid) {
		return PlacementPrivate
	}
	return norm
}

// CapabilitiesOptions configures dynamic capability derivation.
type CapabilitiesOptions struct {
	// Placement controls the reported placement mode and external-egress gating.
	Placement PlacementConfig
	// Known optionally lists the full declared catalog of capability names so
	// unmounted capabilities are surfaced as unavailable (reason: not_configured)
	// rather than silently omitted.
	Known []string
	// Absent maps capability names whose runtime plugin failed to start to their
	// failure cause. The raw error string is classified into a closed reason code
	// and never echoed in the output.
	Absent map[string]string
}

// externalEgressCapabilities are capabilities whose primary function depends on
// outbound internet or third-party SaaS egress and therefore cannot operate in
// airgapped, local-only, or sovereign deployments.
var externalEgressCapabilities = map[string]bool{
	"ad":          true,
	"campaign":    true,
	"cloudflare":  true,
	"crawl":       true,
	"destination": true,
	"dns":         true,
	"domain":      true,
	"email":       true,
	"provider":    true,
	"seo":         true,
	"share":       true,
	"social":      true,
	"tel":         true,
	"transport":   true,
	"web3":        true,
	"webhook":     true,
	"websearch":   true,
	"world":       true,
}

// Capabilities derives the platform capability matrix dynamically from the
// authoritative composed OpenAPI document (d) and runtime options (opts).
//
// Only public operations in d contribute available capabilities. Streaming
// support is derived from the operations themselves (SSE media types, streaming
// GET endpoints, or streaming request schemas). Failed or unmounted capabilities
// are reported with closed-vocabulary reason codes and zero infrastructure
// details.
func Capabilities(d *spec.Document, opts CapabilitiesOptions) CapabilitiesDocument {
	placement := opts.Placement.EffectivePlacement()
	caps := map[string]CapabilityStatus{}
	streaming := map[string]bool{}
	present := map[string]bool{}

	if d != nil {
		for _, path := range slices.Sorted(maps.Keys(d.Paths)) {
			item := d.Paths[path]
			for _, method := range slices.Sorted(maps.Keys(item)) {
				op := item[method]
				if op == nil || !op.Public {
					continue
				}
				isStream := opStreams(path, method, op, d.Components)
				// Surface MCP when the composed document carries the MCP boundary.
				if path == "/v1/mcp" {
					present["mcp"] = true
					if isStream {
						streaming["mcp"] = true
					}
				}
				for _, name := range spec.Products(op.Tags) {
					if name == "" || name == Self {
						continue
					}
					present[name] = true
					if isStream {
						streaming[name] = true
					}
				}
			}
		}
	}

	for name := range present {
		caps[name] = CapabilityStatus{
			Available: true,
			Streaming: streaming[name],
		}
	}

	// Unmounted capabilities declared in Known are reported honestly as
	// unavailable rather than silently omitted.
	for _, name := range opts.Known {
		if name == "" || name == Self {
			continue
		}
		if _, ok := caps[name]; !ok {
			caps[name] = CapabilityStatus{
				Available: false,
				Reason:    ReasonNotConfigured,
			}
		}
	}

	// Live plugin failures override availability using closed reason codes only.
	for name, rawErr := range opts.Absent {
		if name == "" || name == Self {
			continue
		}
		caps[name] = CapabilityStatus{
			Available: false,
			Reason:    FailureReason(rawErr),
		}
	}

	// Apply placement / egress-isolation gating to external-egress capabilities.
	if reason := egressRestrictionReason(opts.Placement, placement); reason != "" {
		for name := range caps {
			if externalEgressCapabilities[name] {
				caps[name] = CapabilityStatus{
					Available: false,
					Reason:    reason,
				}
			}
		}
	}

	return CapabilitiesDocument{
		APIVersion:   CapabilitiesAPIVersion,
		Placement:    placement,
		Capabilities: caps,
	}
}

type capabilitiesIn struct{}

// UseCapabilities mounts GET /v1/platform/capabilities on the light host.
//
// The fleet document is composed once lazily from parts (the same subsets that
// back /v1/openapi.json and GET /v1), so answering this endpoint starts zero
// lazy plugins. Placement environment variables and live plugin health (absent)
// are evaluated per request so runtime state changes take effect immediately.
func UseCapabilities(app *zip.App, parts func() ([]Part, error), known []string, absent func() map[string]string) {
	compose := sync.OnceValues(func() (*spec.Document, error) {
		ps, err := parts()
		if err != nil {
			return nil, err
		}
		return Fleet(ps)
	})
	knownCopy := slices.Clone(known)
	app.Get(CapabilitiesPath, func(context.Context, *capabilitiesIn) (*CapabilitiesDocument, error) {
		doc, err := compose()
		if err != nil {
			return nil, zip.ErrInternal("capabilities unavailable")
		}
		var abs map[string]string
		if absent != nil {
			abs = absent()
		}
		out := Capabilities(doc, CapabilitiesOptions{
			Placement: PlacementFromEnv(),
			Known:     knownCopy,
			Absent:    abs,
		})
		return &out, nil
	}, zip.WithStatus(http.StatusOK),
		zip.WithSummary("Report dynamically derived platform capabilities and placement mode"))
}

func egressRestrictionReason(cfg PlacementConfig, effectivePlacement string) string {
	switch {
	case cfg.Airgapped:
		return ReasonAirgapped
	case cfg.LocalOnly:
		return ReasonLocalOnly
	case effectivePlacement == PlacementSovereign:
		return ReasonDisabledByPlacement
	default:
		return ""
	}
}

// FailureReason maps a raw start failure onto the closed reason vocabulary, so
// a public answer names the kind of failure and never its address or path.
func FailureReason(rawErr string) string {
	low := strings.ToLower(strings.TrimSpace(rawErr))
	switch {
	case strings.Contains(low, "not configured"),
		strings.Contains(low, "unconfigured"),
		strings.Contains(low, "not set"),
		strings.Contains(low, "missing"),
		strings.Contains(low, "required"),
		strings.Contains(low, "master key"),
		strings.Contains(low, "no database"),
		strings.Contains(low, "disabled"):
		return ReasonNotConfigured
	default:
		return ReasonUnavailable
	}
}

func envBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// opStreams reports whether a single OpenAPI operation indicates streaming
// transport (SSE media type, streaming GET path segment, or a streaming request
// body schema field).
func opStreams(path, method string, op *spec.Operation, components *spec.Components) bool {
	if op == nil {
		return false
	}
	m := strings.ToLower(method)
	if m == "get" {
		segs := strings.Split(strings.Trim(path, "/"), "/")
		if len(segs) > 0 {
			last := strings.ToLower(segs[len(segs)-1])
			if last == "stream" || last == "sse" || last == "ws" {
				return true
			}
			for _, seg := range segs {
				s := strings.ToLower(seg)
				if s == "ws" || s == "sse" {
					return true
				}
			}
		}
	}
	if op.Responses != nil {
		if raw, err := json.Marshal(op.Responses); err == nil {
			if strings.Contains(string(raw), "text/event-stream") {
				return true
			}
		}
	}
	if op.RequestBody != nil && hasStreamProperty(op.RequestBody, components) {
		return true
	}
	return false
}

func hasStreamProperty(reqBody any, components *spec.Components) bool {
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return false
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return false
	}
	seen := map[string]bool{}
	return walkForStreamProp(tree, components, seen)
}

func walkForStreamProp(node any, components *spec.Components, seen map[string]bool) bool {
	switch v := node.(type) {
	case map[string]any:
		if props, ok := v["properties"].(map[string]any); ok {
			if streamProp, has := props["stream"].(map[string]any); has {
				if typ, _ := streamProp["type"].(string); typ == "boolean" || typ == "" {
					return true
				}
			}
		}
		if ref, ok := v["$ref"].(string); ok {
			if name, ours := strings.CutPrefix(ref, refPrefix); ours && !seen[name] && components != nil {
				seen[name] = true
				if target, ok := components.Schemas[name]; ok {
					if walkForStreamProp(target, components, seen) {
						return true
					}
				}
			}
		}
		for _, child := range v {
			if walkForStreamProp(child, components, seen) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if walkForStreamProp(item, components, seen) {
				return true
			}
		}
	}
	return false
}
