package types

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"k8s.io/apimachinery/pkg/api/resource"
)

const (
	JSONLogFormat = "json"
	TextLogFormat = "text"
)

type LogConfig struct {
	Format     string        `mapstructure:"format"`
	Level      zerolog.Level `mapstructure:"level"`
	WithCaller bool          `mapstructure:"with_caller"`
}

type SessionConfig struct {
	AuthenticationKey string        `mapstructure:"authentication_key"`
	EncryptionKey     string        `mapstructure:"encryption_key"`
	CookieName        string        `mapstructure:"cookie_name"`
	CookieExpiry      time.Duration `mapstructure:"cookie_expiry"`
}

type DatabaseConfig struct {
	Path string `mapstructure:"path"`
}

type TasksConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

type RedisConfig struct {
	Addr     string `mapstructure:"addr"`
	Password string `mapstructure:"password"`
	DB       int    `mapstructure:"db"`
}

// TailnetConfig is the embedded Headscale. It listens on its own port, apart
// from the portal's.
type TailnetConfig struct {
	ServerURL  string `mapstructure:"server_url"`
	ListenAddr string `mapstructure:"listen_addr"`
	DataDir    string `mapstructure:"data_dir"`
	TLSCert    string `mapstructure:"tls_cert"`
	TLSKey     string `mapstructure:"tls_key"`
	STUNAddr   string `mapstructure:"stun_addr"`
	// CAFile is a PEM bundle of CAs that the server's own tailnet node
	// trusts for Headscale's certificate, on top of the system's. Set it
	// when tls_cert comes from a private CA.
	CAFile string `mapstructure:"ca_file"`
	// NodePort is the UDP port of the server's own tailnet node, 41642 when 0.
	NodePort uint16 `mapstructure:"node_port"`
}

// PortalConfig is the portal's own TLS. With both set the portal serves HTTPS
// on listen_addr. scav join speaks only HTTPS, so without them a TLS proxy must
// sit in front.
type PortalConfig struct {
	TLSCert string `mapstructure:"tls_cert"`
	TLSKey  string `mapstructure:"tls_key"`
}

// K3sConfig is how the server reaches the k3s server on this host.
type K3sConfig struct {
	// Managed makes serve set up the host and run k3s itself.
	Managed bool `mapstructure:"managed"`
	// Binary runs `k3s token create` and `k3s token delete`, and is the k3s
	// that managed mode runs in a build that carries none.
	Binary     string `mapstructure:"binary"`
	Kubeconfig string `mapstructure:"kubeconfig"`
	// APIUpstream is where the server's tailnet node forwards port 6443.
	APIUpstream string `mapstructure:"api_upstream"`
	// AuthzListen is the loopback address of the authorization webhook.
	AuthzListen string `mapstructure:"authz_listen"`
	// RuntimeHandler is the containerd handler of the scav RuntimeClass.
	RuntimeHandler string `mapstructure:"runtime_handler"`
	// ServerPodCIDR is the server node's own pod range in managed mode,
	// outside the agents' pool.
	ServerPodCIDR netip.Prefix
}

// Slot is the CPU and memory that go with one GPU of a class.
type Slot struct {
	CPU    resource.Quantity
	Memory resource.Quantity
}

// TenantConfig is what tenant pods may reach.
type TenantConfig struct {
	// EgressCIDRs are the ranges a tenant pod may reach besides DNS.
	EgressCIDRs []netip.Prefix
}

// Team is a group of people who share Kueue quota. Its name is also the
// Kubernetes namespace, the ClusterQueue and the label value of its machines.
type Team struct {
	Name string `mapstructure:"name"`
	// Group is the identity provider group whose members belong to the team.
	Group string `mapstructure:"group"`
}

// nameRE is what a team or a GPU class may be called.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// reservedTeams are namespaces a team must never take over.
var reservedTeams = map[string]bool{
	"default": true, "kube-system": true, "kube-public": true,
	"kube-node-lease": true, "kueue-system": true,
}

// insecureTLSKnob is Headscale's debug knob that tests use to run without a
// certificate.
const insecureTLSKnob = "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR"

// NodeConfig is what the server tells every machine to set on its kubelet.
type NodeConfig struct {
	// PodMaxPIDs is the most processes one pod may have.
	PodMaxPIDs int `mapstructure:"pod_max_pids"`
	// Reserve is what the owner keeps, out of the node's allocatable.
	Reserve NodeReserve `mapstructure:"reserve"`
}

// NodeReserve is CPU and memory as Kubernetes quantities.
type NodeReserve struct {
	CPU    string `mapstructure:"cpu"`
	Memory string `mapstructure:"memory"`
}

type Config struct {
	// DataDir holds what managed mode puts on disk: the k3s this build
	// carries, the authorization files and k3s's log.
	DataDir          string        `mapstructure:"data_dir"`
	ListenAddr       string        `mapstructure:"listen_addr"`
	AdvertiseURL     string        `mapstructure:"advertise_url"`
	AdminModeTimeout time.Duration `mapstructure:"admin_mode_timeout"`
	// TrustedProxies are the CIDRs allowed to set X-Forwarded-For.
	TrustedProxies []string `mapstructure:"trusted_proxies"`

	Session  SessionConfig  `mapstructure:"session"`
	Database DatabaseConfig `mapstructure:"database"`
	Tasks    TasksConfig    `mapstructure:"tasks"`
	Redis    RedisConfig    `mapstructure:"redis"`
	OIDC     OIDCConfig     `mapstructure:"oidc"`
	Logging  LogConfig      `mapstructure:"logging"`
	Portal   PortalConfig   `mapstructure:"portal"`
	Tailnet  TailnetConfig  `mapstructure:"tailnet"`
	K3s      K3sConfig      `mapstructure:"k3s"`
	Node     NodeConfig     `mapstructure:"node"`

	// Teams and Classes are what a machine may be given. A class is a GPU class
	// like rtx4090-24g.
	Teams   []Team   `mapstructure:"teams"`
	Classes []string `mapstructure:"classes"`
	// Slots is the CPU and memory of one GPU, by class.
	Slots  map[string]Slot
	Tenant TenantConfig

	// AgentRelease is a scav file served to agents with its .sig instead of
	// the one this build carries. It comes from serve --agent-release, for
	// tests, never from the config file.
	AgentRelease string `mapstructure:"-"`
}

// SmallestSlot returns the smallest CPU and the smallest memory of any slot,
// taken separately.
func (c *Config) SmallestSlot() Slot { return SmallestSlot(c.Slots) }

// SmallestSlot returns the smallest CPU and the smallest memory of slots,
// taken separately. It is zero for no slots.
func SmallestSlot(slots map[string]Slot) Slot {
	var out Slot
	first := true
	for _, s := range slots {
		if first || s.CPU.Cmp(out.CPU) < 0 {
			out.CPU = s.CPU.DeepCopy()
		}
		if first || s.Memory.Cmp(out.Memory) < 0 {
			out.Memory = s.Memory.DeepCopy()
		}
		first = false
	}
	return out
}

// TeamNames returns the configured team names.
func (c *Config) TeamNames() []string {
	names := make([]string, 0, len(c.Teams))
	for _, t := range c.Teams {
		names = append(names, t.Name)
	}
	return names
}

func ReadViperConfig(path string, isFile bool) error {
	log.Debug().Msg("Reading config")
	if isFile {
		viper.SetConfigFile(path)
	} else {
		viper.SetConfigName("config")
		if path == "" {
			viper.AddConfigPath("/etc/scav-server/")
			viper.AddConfigPath("$HOME/.scav-server")
			viper.AddConfigPath(".")
		} else {
			viper.AddConfigPath(path)
		}
	}

	viper.SetEnvPrefix("SCAV_SERVER")
	viper.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	viper.AutomaticEnv()

	viper.SetDefault("admin_mode_timeout", 30*time.Minute)
	viper.SetDefault("trusted_proxies", []string{"127.0.0.0/8", "::1/128"})
	viper.SetDefault("tasks.enabled", false)
	viper.SetDefault("redis.addr", "localhost:6379")
	viper.SetDefault("logging.level", "info")
	viper.SetDefault("logging.format", TextLogFormat)
	viper.SetDefault("data_dir", "/var/lib/scav-server")
	viper.SetDefault("k3s.managed", bundle.Release)
	viper.SetDefault("k3s.server_pod_cidr", "10.39.255.0/24")
	viper.SetDefault("k3s.kubeconfig", "/etc/rancher/k3s/k3s.yaml")
	viper.SetDefault("k3s.api_upstream", "127.0.0.1:6443")
	viper.SetDefault("k3s.authz_listen", "127.0.0.1:7445")
	viper.SetDefault("k3s.runtime_handler", "nvidia")
	viper.SetDefault("oidc.groups_claim", "groups")
	viper.SetDefault("node.pod_max_pids", 4096)
	viper.SetDefault("node.reserve.cpu", "2")
	viper.SetDefault("node.reserve.memory", "4Gi")

	if err := viper.ReadInConfig(); err != nil {
		return err
	}

	return nil
}

func GetConfig() (*Config, error) {
	if err := validateConfig(); err != nil {
		return nil, err
	}
	var teams []Team
	if err := viper.UnmarshalKey("teams", &teams); err != nil {
		return nil, fmt.Errorf("teams: %w", err)
	}

	slots := parseSlots(viper.GetStringSlice("classes"))
	var egress []netip.Prefix
	for _, raw := range viper.GetStringSlice("tenant.egress_cidrs") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("tenant.egress_cidrs: %q is not a CIDR", raw)
		}
		if InsideTailnet(p) {
			log.Warn().Str("cidr", p.String()).Msg("tenant.egress_cidrs: this range lies inside a tailnet range, tenant pods never get it")
		}
		egress = append(egress, p.Masked())
	}

	logConfig := getLogConfig()
	zerolog.SetGlobalLevel(logConfig.Level)

	return &Config{
		Teams:   teams,
		Classes: viper.GetStringSlice("classes"),
		Slots:   slots,
		Node: NodeConfig{
			PodMaxPIDs: viper.GetInt("node.pod_max_pids"),
			Reserve: NodeReserve{
				CPU:    viper.GetString("node.reserve.cpu"),
				Memory: viper.GetString("node.reserve.memory"),
			},
		},
		Tenant:           TenantConfig{EgressCIDRs: egress},
		DataDir:          viper.GetString("data_dir"),
		ListenAddr:       viper.GetString("listen_addr"),
		AdvertiseURL:     viper.GetString("advertise_url"),
		AdminModeTimeout: viper.GetDuration("admin_mode_timeout"),
		TrustedProxies:   viper.GetStringSlice("trusted_proxies"),
		Logging:          logConfig,
		Database: DatabaseConfig{
			Path: viper.GetString("database.path"),
		},
		Tasks: TasksConfig{
			Enabled: viper.GetBool("tasks.enabled"),
		},
		Redis: RedisConfig{
			Addr:     viper.GetString("redis.addr"),
			Password: viper.GetString("redis.password"),
			DB:       viper.GetInt("redis.db"),
		},
		Session: SessionConfig{
			CookieName:        viper.GetString("session.cookie_name"),
			CookieExpiry:      viper.GetDuration("session.cookie_expiry"),
			AuthenticationKey: viper.GetString("session.authentication_key"),
			EncryptionKey:     viper.GetString("session.encryption_key"),
		},
		OIDC: OIDCConfig{
			ClientID:     viper.GetString("oidc.client_id"),
			ClientSecret: viper.GetString("oidc.client_secret"),
			Issuer:       viper.GetString("oidc.issuer"),
			Scopes:       viper.GetStringSlice("oidc.scopes"),
			CLIClientID:  viper.GetString("oidc.cli_client_id"),
			GroupsClaim:  viper.GetString("oidc.groups_claim"),
		},
		Portal: PortalConfig{
			TLSCert: viper.GetString("portal.tls_cert"),
			TLSKey:  viper.GetString("portal.tls_key"),
		},
		Tailnet: TailnetConfig{
			ServerURL:  viper.GetString("tailnet.server_url"),
			ListenAddr: viper.GetString("tailnet.listen_addr"),
			DataDir:    viper.GetString("tailnet.data_dir"),
			TLSCert:    viper.GetString("tailnet.tls_cert"),
			TLSKey:     viper.GetString("tailnet.tls_key"),
			STUNAddr:   viper.GetString("tailnet.stun_addr"),
			CAFile:     viper.GetString("tailnet.ca_file"),
			NodePort:   viper.GetUint16("tailnet.node_port"),
		},
		K3s: K3sConfig{
			Managed:        viper.GetBool("k3s.managed"),
			Binary:         k3sBinary(),
			ServerPodCIDR:  netip.MustParsePrefix(viper.GetString("k3s.server_pod_cidr")).Masked(),
			Kubeconfig:     viper.GetString("k3s.kubeconfig"),
			APIUpstream:    viper.GetString("k3s.api_upstream"),
			AuthzListen:    viper.GetString("k3s.authz_listen"),
			RuntimeHandler: viper.GetString("k3s.runtime_handler"),
		},
	}, nil
}

// k3sBinary is k3s.binary. Unmanaged, it is k3s from PATH when unset. A build
// that carries k3s runs its own in managed mode, so then it stays empty.
func k3sBinary() string {
	b := viper.GetString("k3s.binary")
	if b == "" && !viper.GetBool("k3s.managed") {
		return "k3s"
	}
	return b
}

func getLogConfig() LogConfig {
	logLevelStr := viper.GetString("logging.level")
	logLevel, err := zerolog.ParseLevel(logLevelStr)
	if err != nil {
		logLevel = zerolog.InfoLevel
	}

	logFormat := viper.GetString("logging.format")
	if logFormat != JSONLogFormat && logFormat != TextLogFormat {
		logFormat = TextLogFormat
	}

	return LogConfig{
		Format:     logFormat,
		Level:      logLevel,
		WithCaller: viper.GetBool("logging.with_caller"),
	}
}

func validateConfig() error {
	var errorText string

	if viper.GetString("listen_addr") == "" {
		errorText += "listen_addr is required\n"
	}
	if viper.GetString("advertise_url") == "" {
		errorText += "advertise_url is required\n"
	}
	if viper.GetString("database.path") == "" {
		errorText += "database.path is required\n"
	}
	if len(viper.GetString("session.authentication_key")) != 32 {
		return fmt.Errorf("session.authentication_key must be 32 bytes")
	}
	if len(viper.GetString("session.encryption_key")) != 32 {
		return fmt.Errorf("session.encryption_key must be 32 bytes")
	}
	if viper.GetString("oidc.client_id") == "" {
		errorText += "oidc.client_id is required\n"
	}
	if viper.GetString("oidc.issuer") == "" {
		errorText += "oidc.issuer is required\n"
	}
	if viper.GetString("oidc.cli_client_id") == "" {
		errorText += "oidc.cli_client_id is required\n"
	}
	if viper.GetString("oidc.groups_claim") == "" {
		errorText += "oidc.groups_claim must not be empty\n"
	}
	for _, cidr := range viper.GetStringSlice("trusted_proxies") {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			errorText += fmt.Sprintf("trusted_proxies: %q is not a CIDR\n", cidr)
		}
	}

	if (viper.GetString("portal.tls_cert") == "") != (viper.GetString("portal.tls_key") == "") {
		errorText += "portal.tls_cert and portal.tls_key go together, set both or neither\n"
	}

	errorText += validateTailnet()
	errorText += validateTeamsAndClasses()

	if errorText != "" {
		return errors.New(strings.TrimSuffix(errorText, "\n"))
	}
	return nil
}

func validateTailnet() string {
	var errorText string
	for _, key := range []string{"server_url", "listen_addr", "data_dir", "stun_addr"} {
		if viper.GetString("tailnet."+key) == "" {
			errorText += "tailnet." + key + " is required\n"
		}
	}
	// Agents refuse an enrol answer whose control URL is not one, so a join
	// token would be spent for nothing.
	if raw := viper.GetString("tailnet.server_url"); raw != "" {
		if u, err := url.Parse(raw); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errorText += "tailnet.server_url must be an http or https URL with a host\n"
		}
	}
	cert, key := viper.GetString("tailnet.tls_cert"), viper.GetString("tailnet.tls_key")
	switch {
	case cert != "" && key != "":
	case os.Getenv(insecureTLSKnob) != "" && cert == "" && key == "":
		log.Warn().Msg("tailnet has no TLS certificate. " + insecureTLSKnob + " is set, so Headscale serves plain HTTP. Never do this in production")
	default:
		errorText += "tailnet.tls_cert and tailnet.tls_key are required\n"
	}
	if samePort(viper.GetString("listen_addr"), viper.GetString("tailnet.listen_addr")) {
		errorText += "tailnet.listen_addr must differ from listen_addr\n"
	}
	if viper.GetString("k3s.api_upstream") == "" {
		errorText += "k3s.api_upstream is required\n"
	}
	if h := viper.GetString("k3s.runtime_handler"); h != "runc" && h != "nvidia" {
		errorText += "k3s.runtime_handler must be runc or nvidia, the runtimes the Scav hook covers\n"
	}
	errorText += validateK3s()
	if !LoopbackAddr(viper.GetString("k3s.authz_listen")) {
		errorText += "k3s.authz_listen must be a loopback address with a port, like 127.0.0.1:7445\n"
	}
	for _, raw := range viper.GetStringSlice("tenant.egress_cidrs") {
		if _, err := netip.ParsePrefix(raw); err != nil {
			errorText += fmt.Sprintf("tenant.egress_cidrs: %q is not a CIDR\n", raw)
		}
	}
	return errorText
}

// agentPool is the range the server hands agents' pod ranges from. It must
// equal enrol.ClusterCIDR, which a test checks. types does not import enrol,
// which pulls in Headscale.
var agentPool = netip.MustParsePrefix("10.40.0.0/13")

func validateK3s() string {
	var errorText string
	if viper.GetBool("k3s.managed") && !bundle.Release && viper.GetString("k3s.binary") == "" {
		errorText += "k3s.managed needs k3s.binary in a build without k3s inside\n"
	}
	raw := viper.GetString("k3s.server_pod_cidr")
	p, err := netip.ParsePrefix(raw)
	switch {
	case err != nil:
		errorText += fmt.Sprintf("k3s.server_pod_cidr: %q is not a CIDR\n", raw)
	case !p.Addr().Is4():
		errorText += "k3s.server_pod_cidr must be IPv4\n"
	case p.Overlaps(agentPool):
		errorText += "k3s.server_pod_cidr overlaps the agents' pool " + agentPool.String() + "\n"
	}
	if viper.GetString("data_dir") == "" {
		errorText += "data_dir must not be empty\n"
	}
	return errorText
}

// LoopbackAddr reports whether addr is host:port with a loopback IP.
func LoopbackAddr(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// samePort reports whether two listen addresses use the same port.
func samePort(a, b string) bool {
	_, pa, errA := net.SplitHostPort(a)
	_, pb, errB := net.SplitHostPort(b)
	return errA == nil && errB == nil && pa == pb && pa != "0"
}

func validateTeamsAndClasses() string {
	var errorText string
	var teams []Team
	if err := viper.UnmarshalKey("teams", &teams); err != nil {
		return fmt.Sprintf("teams: %v\n", err)
	}
	seen := map[string]bool{}
	for _, t := range teams {
		switch {
		case !nameRE.MatchString(t.Name):
			errorText += fmt.Sprintf("teams: %q must be lowercase letters, digits and dashes, starting with a letter or digit, at most 63 characters\n", t.Name)
		case reservedTeams[t.Name]:
			errorText += fmt.Sprintf("teams: %q is a reserved namespace\n", t.Name)
		case seen[t.Name]:
			errorText += fmt.Sprintf("teams: %q is listed twice\n", t.Name)
		}
		seen[t.Name] = true
	}

	classes := viper.GetStringSlice("classes")
	if len(classes) == 0 {
		errorText += "classes: at least one GPU class is required, like rtx4090-24g\n"
	}
	seen = map[string]bool{}
	for _, c := range classes {
		switch {
		case !nameRE.MatchString(c):
			errorText += fmt.Sprintf("classes: %q must be lowercase letters, digits and dashes, starting with a letter or digit, at most 63 characters\n", c)
		case seen[c]:
			errorText += fmt.Sprintf("classes: %q is listed twice\n", c)
		}
		seen[c] = true
	}
	errorText += validateSlots(classes)
	errorText += validateNode()
	return errorText
}

// parseSlots reads the slots of the classes. validateConfig has already
// checked them.
func parseSlots(classes []string) map[string]Slot {
	slots := map[string]Slot{}
	for _, c := range classes {
		cpu, _ := parseQuantity("slots." + c + ".cpu")
		mem, _ := parseQuantity("slots." + c + ".memory")
		slots[c] = Slot{CPU: cpu, Memory: mem}
	}
	return slots
}

// parseQuantity reads the quantity at key. The message is empty when it is
// good.
func parseQuantity(key string) (resource.Quantity, string) {
	raw := viper.GetString(key)
	if raw == "" {
		return resource.Quantity{}, key + " is required\n"
	}
	q, err := resource.ParseQuantity(raw)
	if err != nil {
		return resource.Quantity{}, fmt.Sprintf("%s is not a quantity, got %q\n", key, raw)
	}
	if q.Sign() <= 0 {
		return resource.Quantity{}, key + " must be positive\n"
	}
	return q, ""
}

func validateNode() string {
	var errorText string
	if viper.GetInt("node.pod_max_pids") <= 0 {
		errorText += "node.pod_max_pids must be positive\n"
	}
	for _, k := range []string{"cpu", "memory"} {
		_, msg := parseQuantity("node.reserve." + k)
		errorText += msg
	}
	return errorText
}

func validateSlots(classes []string) string {
	var errorText string
	for _, c := range classes {
		if !viper.IsSet("slots." + c) {
			errorText += "slots." + c + " is required\n"
			continue
		}
		for _, k := range []string{"cpu", "memory"} {
			_, msg := parseQuantity("slots." + c + "." + k)
			errorText += msg
		}
	}
	return errorText
}

// TailnetRanges are the Tailscale address ranges, which an egress CIDR never
// opens to tenant pods.
var TailnetRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// InsideTailnet reports whether p lies wholly inside a tailnet range.
func InsideTailnet(p netip.Prefix) bool {
	for _, tn := range TailnetRanges {
		if tn.Overlaps(p) && p.Bits() >= tn.Bits() {
			return true
		}
	}
	return false
}
