package manifest

// sql.go — how a replica's connections to hanzo-sql are divided among its processes.
//
// A replica is not one process. The host spawns one child per subsystem, each child is
// a binary with its own connection budget (the driver) and its own administrative pool,
// and they all inherit the host's environment. A budget of 50 stated once in that
// environment is therefore 50 per child, and the three children that keep stores on
// hanzo-sql would hold 150 connections per replica and 450 for three replicas, beside
// everything else that uses the server.
//
// So CLOUD_SQL_CONNS, in the host's environment, is the REPLICA's budget, and the host
// hands each child its share through the child's own environment. A child that opens
// stores on hanzo-sql gets an equal part of it; a child that opens none is given one
// connection, which is all its registry reads need and what a mistake would cost. The
// arithmetic a deployment answers to is in LLM.md: replicas x CLOUD_SQL_CONNS, plus
// every other client of the server, within its max_connections less headroom.
//
// The names below are the driver's (Env, ConnsEnv). This package imports nothing but zip,
// so they are spelled here, and a test holds the two spellings together.

import (
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// SQLStores names, for each subsystem whose stores run on hanzo-sql, the app whose
// process opens them: the customer books (finance, finance-test) are opened by the
// commerce app, the house book by treasury, the definitions by the flag app. It is the one
// list of what is ported; with the DSN set the root package's OrgDB keeps any other
// subsystem on its file, and the host divides the connection budget among the apps
// named here. A port adds its subsystem in the commit that lands it.
var SQLStores = map[string]string{
	"account":            "team",
	"ads":                "ad",
	"affiliates":         "affiliate",
	"agent":              "agent",
	"agent-shares":       "agent",
	"ai":                 "ai",
	"agents":             "agent",
	"audit-audit":        "audit",
	"authors":            "author",
	"automations":        "auto",
	"base":               "base",
	"base-aux":           "base",
	"benchmark":          "benchmark",
	"books":              "finance",
	"books-sandbox":      "finance",
	"campaign":           "campaign",
	"captable":           "captable",
	"channels":           "transport",
	"ci":                 "ci",
	"code":               "code",
	"commerce":           "commerce",
	"commerce-base-aux":  "commerce",
	"commerce-base-data": "commerce",
	"company":            "company",
	"compliance":         "compliance",
	"dataroom":           "dataroom",
	"destinations":       "destination",
	"dev":                "sandbox",
	"docs":               "team",
	"domains":            "domain",
	"entitlements":       "entitlement",
	"environment":        "environment",
	"esign":              "esign",
	"evals":              "eval",
	"experiments":        "experiment",
	"finance":            "commerce",
	"finance-test":       "commerce",
	"flags":              "flag",
	"flow":               "flow",
	"forge_metrics":      "git",
	"functions":          "function",
	"gateway":            "gateway",
	"git":                "git",
	"graph":              "graph",
	"guide":              "guide",
	"guide-blueprint":    "guide",
	"index":              "index",
	"ingress":            "ingress",
	"integrations":       "provider",
	"kms":                "kms",
	"knowledge":          "knowledge",
	"label":              "label",
	"leaderboard":        "leaderboard",
	"legal":              "legal",
	"limits":             "ai",
	"link":               "link",
	"link_index":         "dataroom",
	"marketplace":        "marketplace",
	"network":            "network",
	"notify":             "notify",
	"o11y":               "o11y",
	"o11y_annotations":   "o11y",
	"objects":            "git",
	"ssh_keys":           "git",
	"patent":             "patent",
	"planlinks":          "commerce",
	"platform":           "platform",
	"prefs":              "pref",
	"principal":          "principal",
	"projects":           "project",
	"prompts":            "prompt",
	"provisioning":       "provisioning",
	"public_rooms":       "team",
	"reference":          "reference",
	"referrals":          "referral",
	"requests":           "agent",
	"research":           "research",
	"reward":             "reward",
	"sandbox":            "sandbox",
	"security":           "security",
	"cyber":              "cyber",
	"settings":           "settings",
	"social":             "social",
	"sources":            "devices",
	"sync":               "sync",
	"tasks-account":      "account",
	"tasks-ad":           "ad",
	"tasks-analytics":    "analytics",
	"tasks-admission":    "admission",
	"tasks-affiliate":    "affiliate",
	"tasks-agent":        "agent",
	"tasks-ai":           "ai",
	"tasks-allowance":    "allowance",
	"tasks-amqp":         "amqp",
	"tasks-ask":          "ask",
	"tasks-audit":        "audit",
	"tasks-author":       "author",
	"tasks-authz":        "authz",
	"tasks-auto":         "auto",
	"tasks-base":         "base",
	"tasks-benchmark":    "benchmark",
	"tasks-billing":      "billing",
	"tasks-blueprint":    "blueprint",
	"tasks-finance":      "finance",
	"tasks-bot":          "bot",
	"tasks-campaign":     "campaign",
	"tasks-captable":     "captable",
	"tasks-catalog":      "catalog",
	"tasks-ci":           "ci",
	"tasks-edge":         "edge",
	"tasks-cloudflare":   "cloudflare",
	"tasks-code":         "code",
	"tasks-commerce":     "commerce",
	"tasks-company":      "company",
	"tasks-compliance":   "compliance",
	"tasks-compute":      "compute",
	"tasks-content":      "content",
	"tasks-crawl":        "crawl",
	"tasks-dataroom":     "dataroom",
	"tasks-dataset":      "dataset",
	"tasks-deploy":       "deploy",
	"tasks-destination":  "destination",
	"tasks-dns":          "dns",
	"tasks-domain":       "domain",
	"tasks-email":        "email",
	"tasks-engine":       "engine",
	"tasks-entitlement":  "entitlement",
	"tasks-environment":  "environment",
	"tasks-esign":        "esign",
	"tasks-eval":         "eval",
	"tasks-event":        "event",
	"tasks-exec":         "exec",
	"tasks-experiment":   "experiment",
	"tasks-explorer":     "explorer",
	"tasks-flag":         "flag",
	"tasks-flow":         "flow",
	"tasks-form":         "form",
	"framework":          "framework",
	"tasks-framework":    "framework",
	"tasks-function":     "function",
	"tasks-gateway":      "gateway",
	"tasks-git":          "git",
	"tasks-graph":        "graph",
	"tasks-guide":        "guide",
	"tasks-help":         "help",
	"tasks-iam":          "iam",
	"tasks-index":        "index",
	"tasks-ingress":      "ingress",
	"tasks-kafka":        "kafka",
	"tasks-kms":          "kms",
	"tasks-knowledge":    "knowledge",
	"tasks-kv":           "kv",
	"tasks-label":        "label",
	"tasks-leaderboard":  "leaderboard",
	"tasks-legal":        "legal",
	"tasks-library":      "library",
	"tasks-link":         "link",
	"tasks-lsp":          "lsp",
	"tasks-devices":      "devices",
	"tasks-market":       "market",
	"tasks-marketplace":  "marketplace",
	"tasks-meet":         "meet",
	"tasks-metrics":      "metrics",
	"tasks-ml":           "ml",
	"tasks-mq":           "mq",
	"tasks-network":      "network",
	"tasks-node":         "node",
	"tasks-notify":       "notify",
	"tasks-o11y":         "o11y",
	"tasks-patent":       "patent",
	"tasks-patrol":       "patrol",
	"tasks-platform":     "platform",
	"tasks-plugins":      "plugins",
	"tasks-pref":         "pref",
	"tasks-principal":    "principal",
	"tasks-project":      "project",
	"tasks-prompt":       "prompt",
	"tasks-provider":     "provider",
	"tasks-provisioning": "provisioning",
	"tasks-pubsub":       "pubsub",
	"tasks-reference":    "reference",
	"tasks-referral":     "referral",
	"tasks-registry":     "registry",
	"tasks-research":     "research",
	"tasks-review":       "review",
	"tasks-reward":       "reward",
	"tasks-s3":           "s3",
	"tasks-sandbox":      "sandbox",
	"tasks-sbom":         "sbom",
	"tasks-search":       "search",
	"tasks-security":     "security",
	"tasks-cyber":        "cyber",
	"tasks-seo":          "seo",
	"tasks-settings":     "settings",
	"tasks-share":        "share",
	"tasks-skills":       "skills",
	"tasks-social":       "social",
	"tasks-space":        "space",
	"tasks-standing":     "standing",
	"tasks-studio":       "studio",
	"tasks-sync":         "sync",
	"tasks-task":         "task",
	"tasks-tax":          "tax",
	"tasks-taxonomy":     "taxonomy",
	"tasks-team":         "team",
	"tasks-tel":          "tel",
	"tasks-template":     "template",
	"tasks-tool":         "tool",
	"tasks-train":        "train",
	"tasks-translate":    "translate",
	"tasks-transport":    "transport",
	"tasks-treasury":     "treasury",
	"tasks-triage":       "triage",
	"tasks-trust":        "trust",
	"tasks-usage":        "usage",
	"tasks-validator":    "validator",
	"tasks-wallet":       "wallet",
	"tasks-web3":         "web3",
	"tasks-webhook":      "webhook",
	"tasks-websearch":    "websearch",
	"tasks-workflow":     "workflow",
	"tasks-world":        "world",
	"tasks-worlds":       "worlds",
	"tasks-x402":         "x402",
	"tax":                "tax",
	"taxonomy":           "taxonomy",
	"tel":                "tel",
	"templates":          "template",
	"token_index":        "esign",
	"tools-activation":   "tool",
	"tools-catalog":      "tool",
	"tools-mcp":          "tool",
	"tools-plugins":      "tool",
	"tools-skills":       "tool",
	"tracker":            "task",
	"train":              "train",
	"translate":          "translate",
	"treasury":           "treasury",
	"triage":             "triage",
	"trust":              "trust",
	"validators":         "validator",
	"waitlist":           "admission",
	"wallets":            "wallet",
	"webhooks":           "webhook",
	"world":              "world",
	"x402":               "x402",
}

const (
	sqlDSNEnv   = "CLOUD_SQL_DSN"
	sqlConnsEnv = "CLOUD_SQL_CONNS"
	// sqlConnsDefault is the replica's budget when none is stated.
	sqlConnsDefault = 50
	// sqlShareFloor is the least a child that opens stores can work on: an administrative
	// connection, a store's, and the one a migration holds.
	sqlShareFloor = 4
)

// SQLOwners is the apps that open stores on hanzo-sql, sorted, once each.
func SQLOwners() []string {
	var out []string
	for _, app := range SQLStores {
		if !slices.Contains(out, app) {
			out = append(out, app)
		}
	}
	sort.Strings(out)
	return out
}

// SQLShare is the most connections to hanzo-sql the named app's child may hold at once:
// an equal part of the replica's budget for an app that opens stores, one for any other.
// The host's SQL service enforces it, and the child is told it through its environment.
func SQLShare(app string) int {
	total := sqlConnsDefault
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(sqlConnsEnv))); err == nil && n > 0 {
		total = n
	}
	owners := SQLOwners()
	if slices.Contains(owners, app) {
		return max(sqlShareFloor, total/len(owners))
	}
	return 1
}

// SQLOwned is the subsystems whose stores the named app opens, sorted.
func SQLOwned(app string) []string {
	var out []string
	for sub, owner := range SQLStores {
		if owner == app {
			out = append(out, sub)
		}
	}
	sort.Strings(out)
	return out
}

// sqlMarker stands for the server's address in a child's environment. A child holds no
// credential and dials nothing: every statement goes to the host over the session, and
// the variable only says that stores live on hanzo-sql.
const sqlMarker = "postgres://session@localhost/session?sslmode=disable"

// sqlEnv is what this app's child is started with to reach hanzo-sql, or nothing when
// the deployment keeps no stores on hanzo-sql.
func (a App) sqlEnv() []string {
	if strings.TrimSpace(os.Getenv(sqlDSNEnv)) == "" {
		return nil
	}
	return []string{sqlDSNEnv + "=" + sqlMarker, sqlConnsEnv + "=" + strconv.Itoa(SQLShare(a.Name))}
}

// SQLRefRequiredApps names the apps whose statements the host runs only for a verified
// request or under a named system grant. An app moves here when the host hands it a
// reference for each request it serves and its background work names a grant.
var SQLRefRequiredApps = map[string]bool{
	// the apps with no work outside a request
	"ask":        true,
	"blueprint":  true,
	"bot":        true,
	"captable":   true,
	"cloudflare": true,
	"content":    true,
	"crawl":      true,
	"dns":        true,
	"edge":       true,
	"engine":     true,
	"explorer":   true,
	"framework":  true,
	"kv":         true,
	"lsp":        true,
	"market":     true,
	"meet":       true,
	"ml":         true,
	"mq":         true,
	"patent":     true,
	"pubsub":     true,
	"registry":   true,
	"s3":         true,
	"skills":     true,
	"standing":   true,
	"trust":      true,
	"usage":      true,
	"web3":       true,
	"workflow":   true,
	"worlds":     true,
	// one place that opens a store outside a request, now under a grant
	"amqp":        true,
	"code":        true,
	"environment": true,
	"exec":        true,
	"experiment":  true,
	"flow":        true,
	"graph":       true,
	"kafka":       true,
	"label":       true,
	"patrol":      true,
	"research":    true,
	"review":      true,
	"sbom":        true,
	"search":      true,
	"seo":         true,
	"share":       true,
	"space":       true,
	"tax":         true,
	"template":    true,
	// two such places, reviewed
	"account":   true,
	"ad":        true,
	"allowance": true,
	"author":    true,
	"campaign":  true,
	"catalog":   true,
	"compute":   true,
	"cyber":     true,
	"email":     true,
	"esign":     true,
	"eval":      true,
	"help":      true,
	"index":     true,
	"link":      true,
	"network":   true,
	"pref":      true,
	"prompt":    true,
	"security":  true,
	"settings":  true,
	"validator": true,
	"websearch": true,
}

// SQLSystemGrants names, for each app, the system grants its statements may claim: work
// that no request stands behind.
//
// "platform" lets an app use a store in the platform namespace (an engine's own state,
// a table no tenant owns) with no request behind it; "migrate" lets a store's schema
// migration run when it is opened outside the request that first needed it.
var SQLSystemGrants = map[string][]string{
	"ask":         standard,
	"blueprint":   standard,
	"bot":         standard,
	"captable":    standard,
	"cloudflare":  standard,
	"content":     standard,
	"crawl":       standard,
	"dns":         standard,
	"edge":        standard,
	"engine":      standard,
	"explorer":    standard,
	"framework":   standard,
	"kv":          standard,
	"lsp":         standard,
	"market":      standard,
	"meet":        standard,
	"ml":          standard,
	"mq":          standard,
	"patent":      standard,
	"pubsub":      standard,
	"registry":    standard,
	"s3":          standard,
	"skills":      standard,
	"standing":    standard,
	"trust":       standard,
	"usage":       standard,
	"web3":        standard,
	"workflow":    standard,
	"worlds":      standard,
	"amqp":        standard,
	"code":        standard,
	"environment": standard,
	"exec":        standard,
	"experiment":  standard,
	"flow":        standard,
	"graph":       standard,
	"kafka":       standard,
	"label":       standard,
	"patrol":      standard,
	"research":    standard,
	"review":      standard,
	"sbom":        standard,
	"search":      standard,
	"seo":         standard,
	"share":       standard,
	"space":       standard,
	"tax":         standard,
	"template":    standard,
	"account":     standard,
	"ad":          standard,
	"allowance":   standard,
	"author":      standard,
	"campaign":    standard,
	"catalog":     standardPlus,
	"compute":     standardPlus,
	"cyber":       standard,
	"email":       standard,
	"esign":       standard,
	"eval":        standard,
	"help":        standard,
	"index":       standard,
	"link":        standard,
	"network":     standard,
	"pref":        standard,
	"prompt":      standard,
	"security":    standard,
	"settings":    standard,
	"validator":   standard,
	"websearch":   standard,
}

// standard is what an app that reaches only its tenants' stores through requests holds:
// the platform namespace (its engine's own state) and its stores' migrations.
var standard = []string{"platform", "migrate"}

// standardPlus adds background work that names its own grant (a periodic sync, an ingest
// that outlives its request).
var standardPlus = []string{"platform", "migrate", "background"}

// SQLSharedStores are the subsystems whose stores every app may open, not only the app
// that owns them: a platform-wide plane each process reads (the gateway's policy). The
// host's SQL service refuses any other cross-app open.
var SQLSharedStores = []string{"gateway"}

// SQLShared reports whether any app may open the named subsystem's stores.
func SQLShared(subsystem string) bool { return slices.Contains(SQLSharedStores, subsystem) }

// SQLRefRequired reports whether the named app must present a reference or a grant.
func SQLRefRequired(app string) bool { return SQLRefRequiredApps[app] }

// SQLSystem reports whether app holds the system grant name.
func SQLSystem(app, name string) bool { return slices.Contains(SQLSystemGrants[app], name) }
