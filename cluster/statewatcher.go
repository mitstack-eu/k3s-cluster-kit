package cluster

import (
	"regexp"
	"strings"
)

const PlatformOrigin = "https://api.mitstack.dev"

const (
	seedStateWatcherFile = "cluster/state-watcher.yaml"

	platformOriginPlaceholder      = "__PLATFORM_ORIGIN__"
	platformHostPlaceholder        = "__PLATFORM_HOST__"
	platformPortPlaceholder        = "__PLATFORM_PORT__"
	subscriptionIDPlaceholder      = "__SUBSCRIPTION_ID__"
	resourcePlaceholder            = "__RESOURCE__"
	clusterApplicationsPlaceholder = "__CLUSTER_APPLICATIONS__"

	defaultHTTPSPort = "443"
)

// platformOriginRe takes a DNS name and an optional port, since the watcher's network policy admits the platform by name.
var platformOriginRe = regexp.MustCompile(`^https://((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)(?::([1-9][0-9]{0,4}))?$`)

// clusterApplications names the Argo CD Applications of every kind of cluster together, and a name that a cluster lacks does no harm.
var clusterApplications = []string{
	"argocd", "cert-manager", "cilium", "cloudnative-pg", "cluster-root", "external-secrets", "kured", "kyverno", "localpv-lvm",
	"openbao", "repository-credentials", "sealed-secrets", "system-upgrade-controller", "traefik", "trust-manager",
}

// StateWatcherInputs names the platform the state watcher tells, and the subscription and the resource that the cluster itself is in its records.
type StateWatcherInputs struct {
	PlatformOrigin string
	SubscriptionID string
	Resource       string
}

// RenderStateWatcher renders the state watcher's seed file, keyed by its repository path; its pod cannot start while scripts/nodeagent/digest names an image without the program.
func RenderStateWatcher(in StateWatcherInputs) (map[string]string, error) {
	if err := CheckPatterns("the state watcher", []PatternCheck{
		{"PlatformOrigin", in.PlatformOrigin, platformOriginRe},
		{"SubscriptionID", in.SubscriptionID, LabelValueRe},
		{"Resource", in.Resource, LabelValueRe},
	}); err != nil {
		return nil, err
	}
	origin := platformOriginRe.FindStringSubmatch(in.PlatformOrigin)
	host, port := origin[1], origin[2]
	if port == "" {
		port = defaultHTTPSPort
	}
	return map[string]string{seedStateWatcherFile: strings.NewReplacer(
		nodeAgentImagePlaceholder, nodeAgentImage,
		platformOriginPlaceholder, in.PlatformOrigin,
		platformHostPlaceholder, host,
		platformPortPlaceholder, port,
		subscriptionIDPlaceholder, in.SubscriptionID,
		resourcePlaceholder, in.Resource,
		clusterApplicationsPlaceholder, strings.Join(clusterApplications, ","),
	).Replace(script("nodeagent/state-watcher.yaml"))}, nil
}
