package software

import (
	"strconv"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/cpe"
)

// azureDecoders maps an Azure resource type to its decoders. Keys are
// lowercase, which is the form Resource Graph reports and the form decodersFor
// canonicalises to.
//
// Azure detection is free: listAllQuery already projects `properties` and ARG
// returns them inline, so unlike AWS there is no hydration step and no API
// call. Detection hooks parseARGRow rather than an enricher because Azure
// enrichers take *templates.ARGQueryResult and that stage is wired only into
// configuration_scan.
var azureDecoders = map[string][]decoder{
	"microsoft.dbforpostgresql/flexibleservers":  {azureVersionProp("version", "postgresql")},
	"microsoft.dbformysql/flexibleservers":       {azureVersionProp("version", "mysql")},
	"microsoft.cache/redis":                      {azureVersionProp("redisVersion", "redis")},
	"microsoft.containerservice/managedclusters": {aksVersion},
	"microsoft.web/sites":                        {webAppStack},
}

// azureVersionProp builds a decoder for the common Azure shape: one flat
// property naming the engine version of a resource whose type already fixes
// the product.
func azureVersionProp(key, product string) decoder {
	return func(props map[string]any) []finding {
		raw, ok := stringProp(props, key)
		if !ok {
			return nil
		}
		return []finding{{
			product:  product,
			version:  cpe.NormalizeVersion(raw),
			source:   "azure-db-version",
			evidence: key + "=" + raw,
		}}
	}
}

// aksVersion prefers currentKubernetesVersion over kubernetesVersion. A
// cluster created at "1.30" reports that as kubernetesVersion and the patch it
// actually runs as currentKubernetesVersion; the running patch is the real
// observation, and the more precise the version the narrower the CVE set it
// resolves to.
func aksVersion(props map[string]any) []finding {
	raw, ok := stringProp(props, "currentKubernetesVersion")
	key := "currentKubernetesVersion"
	if !ok {
		raw, ok = stringProp(props, "kubernetesVersion")
		key = "kubernetesVersion"
	}
	if !ok {
		return nil
	}
	return []finding{{
		product:  "kubernetes",
		version:  cpe.NormalizeVersion(raw),
		source:   "aks-version",
		evidence: key + "=" + raw,
	}}
}

// webAppStackProducts maps the runtime stack name an App Service
// linuxFxVersion uses to the product NVD indexes. An unlisted stack yields
// nothing.
var webAppStackProducts = map[string]string{
	"PYTHON": "python",
	"NODE":   "node.js",
	"PHP":    "php",
	"DOTNET": ".net",
	"JAVA":   "openjdk",
	"JAVASE": "openjdk",
	"TOMCAT": "tomcat",
	"RUBY":   "ruby",
	"GO":     "go",
}

// webAppStack reads properties.siteConfig.linuxFxVersion, e.g. PYTHON|3.11,
// NODE|20-lts, TOMCAT|10.0-java17 or DOCKER|nginx:1.25.3.
//
// siteConfig is read with a checked assertion: ARG returns it as a nested
// object today, but a property bag is map[string]any and a value the schema
// calls an object can arrive as nil, a string or a list. An unchecked
// assertion here would panic inside list-all's hot path.
func webAppStack(props map[string]any) []finding {
	siteConfig, ok := props["siteConfig"].(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := stringProp(siteConfig, "linuxFxVersion")
	if !ok {
		return nil
	}

	stack, value, found := strings.Cut(raw, "|")
	if !found || value == "" {
		return nil
	}
	stack = strings.ToUpper(stack)

	// A container site names an image rather than a managed stack. It goes
	// through the same reference parser tier 2 uses, so the official-image
	// allowlist and the OS-base-image exclusion are enforced in one place.
	if stack == "DOCKER" || stack == "DOCKER-COMPOSE" {
		return []finding{imageFinding(value, "azure-linuxfxversion")}
	}

	version := cpe.NormalizeVersion(value)

	var product string
	if stack == "DOTNETCORE" {
		// NVD indexes .NET Core (1.x-3.1) and .NET (5.0+) as separate
		// products; the wrong one is a well-formed CPE that matches nothing.
		major, ok := leadingMajor(version)
		if !ok || major < 1 {
			return nil
		}
		product = ".net_core"
		if major >= 5 {
			product = ".net"
		}
	} else if p, ok := webAppStackProducts[stack]; ok {
		product = p
	} else {
		return nil
	}
	return []finding{{
		product:  product,
		version:  version,
		source:   "azure-linuxfxversion",
		evidence: "linuxFxVersion=" + raw,
	}}
}

// leadingMajor parses the digits before the first '.' of a version.
func leadingMajor(version string) (int, bool) {
	head, _, _ := strings.Cut(version, ".")
	n, err := strconv.Atoi(head)
	return n, err == nil
}
