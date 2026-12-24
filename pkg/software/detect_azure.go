package software

import (
	"strconv"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/cpe"
)

// azureDecoders maps an Azure resource type to its decoders. Keys are
// lowercase, the form Resource Graph reports. listAllQuery already projects
// `properties`, so there is no hydration step and no API call.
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

// aksVersion prefers currentKubernetesVersion: a cluster created at "1.30"
// reports that as kubernetesVersion and the patch it actually runs as
// currentKubernetesVersion. Inventory should carry what is running.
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
// siteConfig is asserted, not assumed: a property bag is map[string]any, and
// an object the schema promises can arrive as nil, a string or a list. An
// unchecked assertion would panic inside list-all's hot path.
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

	product, ok := webAppStackProducts[stack]
	if stack == "DOTNETCORE" {
		product, ok = dotnetProduct(version)
	}
	if !ok {
		return nil
	}
	return []finding{{
		product:  product,
		version:  version,
		source:   "azure-linuxfxversion",
		evidence: "linuxFxVersion=" + raw,
	}}
}

// dotnetProduct resolves DOTNETCORE's product from the observed major. NVD
// indexes .NET Core (1.x-3.1) separately from .NET (5.0+, after the rename),
// so the stack name alone cannot name it and the wrong one is a well-formed
// CPE that matches nothing.
func dotnetProduct(version string) (string, bool) {
	head, _, _ := strings.Cut(version, ".")
	major, err := strconv.Atoi(head)
	switch {
	case err != nil || major < 1:
		return "", false
	case major >= 5:
		return ".net", true
	default:
		return ".net_core", true
	}
}
