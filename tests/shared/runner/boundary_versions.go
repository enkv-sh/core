package main

func reviewedLocalModuleVersion(path string) string {
	switch path {
	case nativeProcessPath, testServicePath, "enkv.sh/sdk/artifact", generatorSDKPath, cloudflareProtocolPath,
		generatorExamplePath, "enkv.sh/telemetry", "enkv.sh/core", "enkv.sh/crypto", "enkv.sh/providers/aws", "enkv.sh/providers/gcp",
		"enkv.sh/compositions/generatorhost", "enkv.sh/compositions/outputhost",
		"enkv.sh/compositions/manifesthost", "enkv.sh/compositions/configuration",
		"enkv.sh/compositions/observability", "enkv.sh/compositions/aws", "enkv.sh/compositions/gcp",
		"enkv.sh/compositions/full", "enkv.sh/tests/fixtures/output-contract-test",
		"enkv.sh/sdk/protocols/output", outputSDKPath, manifestSDKPath,
		"enkv.sh/sdk/protocols/manifest-generator", outputExamplePath, manifestExamplePath:
		return "v0.1.3"
	default:
		return qualifiedPluginVersion(path)
	}
}
