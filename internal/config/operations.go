package config

// OperationsConfig controls shared research, observability and execution services.
// Secrets and storage roots are deliberately not configurable by tool arguments.
type OperationsConfig struct {
	FetchEnabled         bool          `yaml:"fetch_enabled" json:"fetch_enabled"`
	HTTPEnabled          bool          `yaml:"http_enabled" json:"http_enabled"`
	RecordHTTP           bool          `yaml:"record_http" json:"record_http"`
	RecordLLM            bool          `yaml:"record_llm" json:"record_llm"`
	RetentionDays        int           `yaml:"retention_days" json:"retention_days"`
	MaxBodyBytes         int           `yaml:"max_body_bytes" json:"max_body_bytes"`
	AllowPrivateHTTP     bool          `yaml:"allow_private_http" json:"allow_private_http"`
	ScriptReview         bool          `yaml:"script_review" json:"script_review"`
	AssetEnrichEnabled   bool          `yaml:"asset_enrich_enabled" json:"asset_enrich_enabled"`
	AssetEnrichHTTPProbe bool          `yaml:"asset_enrich_http_probe" json:"asset_enrich_http_probe"`
	Sandbox              SandboxConfig `yaml:"sandbox" json:"sandbox"`
}
type SandboxConfig struct {
	Enabled           bool    `yaml:"enabled" json:"enabled"`
	Image             string  `yaml:"image" json:"image"`
	Network           string  `yaml:"network" json:"network"` // none | bridge | egress_enforced | explicitly provisioned network
	EgressMITMEnabled bool    `yaml:"egress_mitm_enabled" json:"egress_mitm_enabled"`
	DockerProxyURL    string  `yaml:"docker_proxy_url,omitempty" json:"docker_proxy_url,omitempty"`
	DockerProxyToken  string  `yaml:"docker_proxy_token,omitempty" json:"docker_proxy_token,omitempty"`
	DockerAPIVersion  string  `yaml:"docker_api_version,omitempty" json:"docker_api_version,omitempty"`
	MemoryMiB         int     `yaml:"memory_mib" json:"memory_mib"`
	CPUs              float64 `yaml:"cpus" json:"cpus"`
	PIDs              int     `yaml:"pids" json:"pids"`
}
