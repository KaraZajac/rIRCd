use bcrypt::{hash, DEFAULT_COST};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_DIR: &str = "/etc/rIRCd";

// ─── Top-level Config ─────────────────────────────────────────────────────────

#[derive(Clone, Deserialize, Serialize)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub opers: Vec<OperConfig>,
    /// Servers this one may link to. See docs/server-linking.md.
    #[serde(default)]
    pub links: Vec<LinkConfig>,
    #[serde(default)]
    pub webirc: Option<WebircConfig>,
    /// File hosting endpoint (draft/filehost).
    #[serde(default)]
    pub filehost: Option<FilehostConfig>,
    /// Outgoing mail, used to send account verification codes
    /// (draft/account-registration VERIFY). Present = verification required.
    #[serde(default)]
    pub email: Option<EmailConfig>,
    /// Ask a DNS blocklist about every public address that connects.
    #[serde(default)]
    pub dnsbl: Option<DnsblConfig>,
    /// Kinds of client, and what each kind is allowed. See `ClassConfig`.
    #[serde(default)]
    pub classes: Vec<ClassConfig>,
    /// Let go of accounts and channel registrations nobody has used in a
    /// long time. Off unless set: this is a policy, and a server with real
    /// people on it should choose it rather than be handed one.
    #[serde(default)]
    pub expiry: Option<ExpiryConfig>,
    /// Web Push notifications (draft/webpush).
    #[serde(default)]
    pub webpush: Option<WebpushConfig>,
    /// VAPID key and HTTP client for draft/webpush — built at startup, not serialised.
    #[serde(skip)]
    pub webpush_runtime: Option<std::sync::Arc<crate::webpush::WebpushRuntime>>,
    /// The servers this one is linked to right now. Built at startup, shared
    /// with every command handler so LINKS and LUSERS can answer for the
    /// network rather than for this server alone.
    #[serde(skip)]
    pub links_runtime: Option<std::sync::Arc<tokio::sync::RwLock<crate::link::LinkRegistry>>>,
    /// MariaDB connection settings.
    #[serde(default)]
    pub database: DatabaseConfig,
    /// Live connection pool — populated after `load()`, not serialised.
    #[serde(skip)]
    pub db: Option<sqlx::MySqlPool>,
    /// Whether the database is answering; consulted before work that would
    /// otherwise stall the command loop. Not serialised.
    #[serde(skip)]
    pub db_health: crate::persist::DbHealth,
    /// Background writer for channel and conversation history, not serialised.
    #[serde(skip)]
    pub history: Option<crate::persist::HistoryWriter>,
    /// The TLS acceptor the listeners consult per connection, so REHASH can swap
    /// in a renewed certificate without dropping anyone.
    #[serde(skip)]
    pub tls_acceptor: Option<std::sync::Arc<tokio::sync::RwLock<tokio_rustls::TlsAcceptor>>>,
}

impl std::fmt::Debug for Config {
    /// Hand-written because the TLS acceptor has no Debug, and because printing a
    /// configuration should not print its passwords.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("network", &self.network)
            .field("limits", &self.limits)
            .field("opers", &self.opers.len())
            .field("tls_enabled", &self.tls_enabled())
            .field("filehost", &self.filehost.is_some())
            .field("email", &self.email.is_some())
            .field("webpush", &self.webpush.is_some())
            .field("database", &self.database.database)
            .finish()
    }
}

// ─── Database ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DatabaseConfig {
    #[serde(default = "default_db_host")]
    pub host: String,
    #[serde(default = "default_db_port")]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_db_name")]
    pub database: String,
}

fn default_casemapping() -> String {
    "ascii".to_string()
}

fn default_db_host() -> String {
    "localhost".into()
}
fn default_db_port() -> u16 {
    3306
}
fn default_db_name() -> String {
    "rircdb".into()
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            host: default_db_host(),
            port: default_db_port(),
            user: String::new(),
            password: String::new(),
            database: default_db_name(),
        }
    }
}

impl DatabaseConfig {
    pub fn connection_url(&self) -> String {
        format!(
            "mysql://{}:{}@{}:{}/{}",
            self.user, self.password, self.host, self.port, self.database
        )
    }
}

// ─── Filehost ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FilehostConfig {
    /// HTTP listen address (e.g. "0.0.0.0:8080").
    #[serde(default = "default_filehost_listen")]
    pub listen: String,
    /// Public base URL that clients use to reach uploads (e.g. "https://irc.example.com/uploads").
    pub public_url: String,
    /// Directory on disk where uploaded files are stored.
    #[serde(default = "default_filehost_dir")]
    pub upload_dir: String,
    /// How many files one account may upload in an hour. 0 for as many as
    /// they like — which on a server anybody can register on means as much
    /// disk as they like.
    #[serde(default = "default_max_uploads_per_hour")]
    pub max_uploads_per_hour: usize,
    /// Maximum upload size in bytes (default 50 MiB).
    #[serde(default = "default_filehost_max_size")]
    pub max_size: usize,
    /// What to tell a client that arrived by a particular door instead.
    ///
    /// A network reachable both by name and as a hidden service has two front
    /// doors to one file host. A client that came in through the onion service
    /// and is handed the public name has been sent out of Tor to fetch a file,
    /// which is the one thing it was trying not to do — and its client may
    /// simply refuse, so sharing a file does not work for it at all. Naming
    /// the listener here says what that client should be told.
    #[serde(default)]
    pub alternates: Vec<FilehostAlternate>,
}

/// One door and the address to give the people who came through it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FilehostAlternate {
    /// The listener, spelled as it is in `[server] listen` — `127.0.0.1:6668`.
    pub listener: String,
    /// The base URL to advertise to clients that arrived on it.
    pub public_url: String,
}

fn default_filehost_listen() -> String {
    "0.0.0.0:8080".into()
}
fn default_filehost_dir() -> String {
    "/var/lib/rircd/uploads".into()
}
fn default_filehost_max_size() -> usize {
    50 * 1024 * 1024
}

// ─── Email ────────────────────────────────────────────────────────────────────

/// SMTP settings for account verification mail. Configuring this section turns on
/// email verification: REGISTER then requires a real address and replies
/// VERIFICATION_REQUIRED until the account is confirmed with VERIFY.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmailConfig {
    /// SMTP server hostname.
    pub smtp_host: String,
    /// SMTP port (587 for STARTTLS submission, 465 for implicit TLS, 25 for plain).
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// SMTP username; omit for an unauthenticated relay.
    #[serde(default)]
    pub smtp_user: Option<String>,
    /// SMTP password; omit for an unauthenticated relay.
    #[serde(default)]
    pub smtp_password: Option<String>,
    /// Connection security: "starttls" (default), "tls" (implicit) or "none".
    #[serde(default = "default_smtp_encryption")]
    pub encryption: String,
    /// From address, e.g. "ExampleNet <noreply@example.com>".
    pub from: String,
    /// Subject line of the verification mail.
    #[serde(default = "default_email_subject")]
    pub subject: String,
    /// Subject line of a password reset mail.
    #[serde(default = "default_reset_subject")]
    pub reset_subject: String,
    /// The least time between two messages to one address, in seconds
    /// (default a quarter hour). Asking for a message is free and the address
    /// is the client's to choose, so the address itself gets a say, whoever
    /// asks and by whichever of REGISTER or RESETPASS.
    #[serde(default = "default_mail_gap")]
    pub mail_gap_secs: u64,
    /// How long a verification code stays valid, in seconds (default 24h).
    #[serde(default = "default_code_expiry")]
    pub code_expiry_secs: i64,
}

fn default_smtp_port() -> u16 {
    587
}
fn default_smtp_encryption() -> String {
    "starttls".into()
}
fn default_email_subject() -> String {
    "Your IRC account verification code".into()
}
fn default_reset_subject() -> String {
    "Your IRC password reset code".into()
}
fn default_mail_gap() -> u64 {
    900
}
fn default_code_expiry() -> i64 {
    86_400
}

// ─── DNS blocklists ───────────────────────────────────────────────────────────

/// A DNS blocklist to ask about every public address that connects.
///
/// The addresses that open connections to IRC servers by the thousand are the
/// same ones that do it to everybody else, and somebody has already written
/// them down. Asked once per address and cached; a lookup that times out
/// counts as not listed, so a resolver outage never locks everybody out.
// ─── What the protocol promises ───────────────────────────────────────────────
//
// `ISUPPORT` is a promise. A client that reads `NICKLEN=32` will not offer a
// longer one; one that reads `TOPICLEN=307` will not warn somebody their
// topic is about to be cut. Every one of these numbers used to be written
// twice — once in the token the server sends and once in the code that
// enforces it — which is how `CHANLIMIT` came to advertise fifty while the
// configuration said something else. They are written once now, and the
// token is built from the same constant the check reads.

/// Longest nick.
pub const NICKLEN: usize = 32;
/// Longest channel name, including the `#`.
pub const CHANNELLEN: usize = 64;
/// Longest real name.
pub const NAMELEN: usize = 128;
/// Longest topic; anything longer is cut rather than refused.
pub const TOPICLEN: usize = 307;
/// Longest kick comment.
pub const KICKLEN: usize = 307;
/// Longest away message.
pub const AWAYLEN: usize = 307;
/// Longest host, which bounds what `SETHOST` will take.
pub const HOSTLEN: usize = 64;
/// Longest username.
pub const USERLEN: usize = 32;
/// Longest channel key.
pub const KEYLEN: usize = 64;
/// How many masks one of a channel's lists holds.
pub const MAXLIST: usize = 100;
/// How many masks somebody may be ignoring at once.
pub const SILENCE: usize = 32;
/// How many nicks somebody may watch at once.
pub const MONITOR: usize = 100;
/// How many metadata keys one target may have.
pub const METADATA_KEYS: usize = 50;
/// The most history one `CHATHISTORY` may ask for.
pub const CHATHISTORY_MAX: usize = 200;

/// One kind of client, and what that kind is allowed.
///
/// `[limits]` says what *a* client may do, which is the right answer only
/// when every client is the same. A gateway carrying two hundred people from
/// one address, a bot that must not be pinged out while it thinks, and
/// somebody on a phone are not the same thing, and a server with one set of
/// numbers is a server tuned for whichever of them it would rather lose.
///
/// A connection lands in the first class whose `hosts` it matches; a class
/// with no `hosts` matches everybody, so it is the one to put last. Anything
/// left unset falls through to `[limits]` and `[server]`, which means adding
/// a class changes nothing except what it says.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClassConfig {
    pub name: String,
    /// Addresses in this class: globs (`10.0.0.*`, `*.example.org`) or
    /// networks in CIDR form (`10.0.0.0/8`). Empty matches everybody.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// How many connections this class may hold at once. 0 or unset for as
    /// many as the server will take.
    #[serde(default)]
    pub max_clients: Option<usize>,
    /// How many one address may hold, within this class.
    #[serde(default)]
    pub max_per_ip: Option<usize>,
    /// How long a connection here may be quiet before it is pinged.
    #[serde(default)]
    pub ping_secs: Option<u64>,
    /// Commands it may send back to back before being throttled.
    #[serde(default)]
    pub flood_burst: Option<f64>,
    /// Commands per second its allowance refills at.
    #[serde(default)]
    pub flood_rate: Option<f64>,
    /// Messages that may be queued for it before it is dropped for not
    /// reading. A gateway needs a deeper queue than a phone.
    #[serde(default)]
    pub sendq: Option<usize>,
}

impl ClassConfig {
    /// Whether a connecting address belongs to this class. A class with no
    /// addresses named is the one everybody falls into.
    pub fn covers(&self, host: &str) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        self.hosts.iter().any(|pattern| {
            if pattern.contains('/') {
                crate::persist::address_in(pattern, host).unwrap_or(false)
            } else {
                crate::user::glob_match(&pattern.to_lowercase(), &host.to_lowercase())
            }
        })
    }
}

/// What a services package would call nick and channel expiry.
///
/// An account nobody has logged in to for `accounts_days` is erased, and the
/// nick it reserved is free again; a channel registration nobody who holds it
/// has visited for `channels_days` is given up, and the channel goes on as an
/// ordinary one. Somebody who stays connected the whole time is not "unseen":
/// a live login and a holder standing in the room both count as use. Zero,
/// the default, means never.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ExpiryConfig {
    #[serde(default)]
    pub accounts_days: u32,
    #[serde(default)]
    pub channels_days: u32,
    /// How long a shared file is kept. Disk is the one thing here nothing
    /// else reclaims: an account that stops uploading stops costing more,
    /// but what it uploaded stays until somebody says otherwise.
    #[serde(default)]
    pub uploads_days: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DnsblConfig {
    /// Zones to ask, e.g. `["dnsbl.dronebl.org"]`. The first that answers
    /// decides.
    pub zones: Vec<String>,
    /// `reject` (the default) turns a listed address away with an ERROR
    /// naming the zone; `warn` lets it in and logs.
    #[serde(default = "default_dnsbl_action")]
    pub action: String,
    /// How long to wait for a zone before treating the address as unlisted.
    #[serde(default = "default_dnsbl_timeout")]
    pub timeout_secs: u64,
    /// How long an answer is remembered.
    #[serde(default = "default_dnsbl_cache")]
    pub cache_secs: u64,
}

fn default_dnsbl_action() -> String {
    "reject".into()
}
fn default_dnsbl_timeout() -> u64 {
    2
}
fn default_dnsbl_cache() -> u64 {
    600
}

// ─── Web Push ─────────────────────────────────────────────────────────────────

/// Web Push notifications (draft/webpush). Configuring this section lets clients
/// register push endpoints with `WEBPUSH REGISTER` and receive direct messages and
/// highlights while their app is asleep.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebpushConfig {
    /// VAPID contact, used as the JWT `sub` claim. Push services require a
    /// `mailto:` or `https:` URL identifying the operator.
    pub contact: String,
    /// Where the VAPID private key lives; generated on first start if absent.
    #[serde(default = "default_vapid_key_file")]
    pub key_file: String,
    /// Maximum push endpoints one account may have registered at a time.
    #[serde(default = "default_max_subscriptions")]
    pub max_subscriptions_per_account: usize,
    /// TTL (seconds) asked of the push service for each notification.
    #[serde(default = "default_push_ttl")]
    pub ttl_secs: u32,
    /// Consecutive delivery failures tolerated before a subscription is dropped.
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    /// Allow endpoints that resolve to loopback or private addresses. Off by
    /// default; only turn it on to test against a push service on your own network.
    #[serde(default)]
    pub allow_private_endpoints: bool,
}

fn default_vapid_key_file() -> String {
    "/etc/rIRCd/vapid.key".into()
}
fn default_max_subscriptions() -> usize {
    5
}
fn default_push_ttl() -> u32 {
    3600
}
fn default_max_failures() -> u32 {
    5
}

// ─── Server ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WebircConfig {
    /// Password gateways must send to use WEBIRC.
    pub password: String,
    /// The addresses allowed to use it, exactly or as a network in CIDR form.
    ///
    /// WEBIRC lets whoever sends it say what address a connection really came
    /// from, which is the one fact everything else is judged on: the K-lines,
    /// the D-lines, a channel ban on a host, the cloak, and the budget a failed
    /// login spends. A password alone guards it, and a password is the kind of
    /// secret that is handed to whoever runs a gateway, written into their
    /// configuration, and eventually read by somebody else.
    ///
    /// So it is guarded the way `trusted_proxies` guards `X-Forwarded-For`:
    /// believed only from an address the operator named. Empty means nobody,
    /// because a list that means everybody when left blank is a list nobody
    /// fills in.
    #[serde(default)]
    pub hosts: Vec<String>,
}

#[cfg(test)]
mod webirc_tests {
    use super::*;

    fn with(hosts: &[&str]) -> WebircConfig {
        WebircConfig {
            password: "secret".into(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
        }
    }

    /// Empty means nobody. A list that means everybody when left blank is a
    /// list nobody fills in, and WEBIRC decides what address every other
    /// judgement is made on.
    #[test]
    fn no_hosts_named_means_no_gateway_is_believed() {
        let w = with(&[]);
        assert!(!w.allows("203.0.113.5"));
        assert!(!w.allows("127.0.0.1"));
        assert!(!w.allows(""));
    }

    #[test]
    fn a_named_address_is_believed_and_others_are_not() {
        let w = with(&["203.0.113.5", "127.0.0.1"]);
        assert!(w.allows("203.0.113.5"));
        assert!(w.allows("127.0.0.1"));
        assert!(!w.allows("203.0.113.6"));
        assert!(!w.allows("198.51.100.1"));
    }

    /// A gateway farm is a network, not an address.
    #[test]
    fn a_network_may_be_named_instead_of_an_address() {
        let w = with(&["10.0.0.0/8", "2001:db8::/32"]);
        assert!(w.allows("10.1.2.3"));
        assert!(w.allows("10.255.255.255"));
        assert!(!w.allows("11.0.0.1"));
        assert!(w.allows("2001:db8::1"));
        assert!(!w.allows("2001:db9::1"));
    }

    /// Something that is not an address matches no address, rather than all.
    #[test]
    fn a_host_entry_that_is_not_an_address_matches_nothing() {
        let w = with(&["not.an.address"]);
        assert!(!w.allows("203.0.113.5"));
        assert!(w.allows("not.an.address"), "except itself, spelled exactly");
    }
}

impl WebircConfig {
    /// Whether a connection from this address may speak for somebody else.
    pub fn allows(&self, addr: &str) -> bool {
        self.hosts.iter().any(|h| {
            h == addr || crate::persist::address_in(h, addr).unwrap_or(false)
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    #[serde(default = "default_server_name")]
    pub name: String,
    #[serde(default = "default_listen")]
    pub listen: Vec<String>,
    #[serde(default)]
    pub listen_tls: Vec<String>,
    /// WebSocket listen addresses (e.g. [":7667"]).
    #[serde(default)]
    pub listen_ws: Vec<String>,
    /// WebSocket-over-TLS listen addresses (e.g. [":7697"]).
    #[serde(default)]
    pub listen_wss: Vec<String>,
    /// MOTD text displayed to clients on connect (inline, not a file path).
    #[serde(default = "default_motd")]
    pub motd: String,
    #[serde(default = "default_registration_timeout")]
    pub registration_timeout_secs: u64,
    #[serde(default = "default_ping_timeout")]
    pub ping_timeout_secs: u64,
    #[serde(default = "default_disconnect_timeout")]
    pub disconnect_timeout_secs: u64,
    /// If set, 005 CLIENTTAGDENY=... and relay drops these client-only tags.
    #[serde(default)]
    pub client_tag_deny: Option<Vec<String>>,
    /// If set, connecting clients receive an HMAC-SHA256-based virtual host cloak.
    #[serde(default)]
    pub cloak_key: Option<String>,
    /// Contact shown by the ADMIN command; who runs this server.
    #[serde(default)]
    pub admin_name: Option<String>,
    /// Location or description shown by ADMIN.
    #[serde(default)]
    pub admin_location: Option<String>,
    /// Contact address shown by ADMIN.
    #[serde(default)]
    pub admin_email: Option<String>,
    /// Reserve registered nicks for the account that owns them. On by default:
    /// registering an account is what claims the nick.
    #[serde(default = "default_nick_protection")]
    pub nick_protection: bool,
    /// Addresses whose `X-Forwarded-For` this server will believe.
    ///
    /// A plaintext WebSocket listener usually sits behind a reverse proxy, and
    /// the header is how the proxy says who the client really is. It is also
    /// just a header: anybody can send one. Believing it from whoever asks
    /// means a client picks its own address — which picks which bans apply to
    /// it, which connection limit it counts against, whose failed-login budget
    /// it spends, and what everybody else sees as its host.
    ///
    /// So it is believed only from the addresses named here, and the connection
    /// the proxy made is what is checked against this list. Empty by default,
    /// which means the socket's own address is used and the header is ignored.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Who may bring a new channel into being: `anyone`, `accounts` or
    /// `opers`. This gates creating one, never joining one that exists.
    ///
    /// `accounts` is the interesting setting. A channel made by somebody who
    /// is not logged in has no founder and never gets one, so it belongs to
    /// nobody for as long as it exists; requiring an account makes "every
    /// channel has an owner" true by construction rather than by luck.
    #[serde(default = "default_channel_creation")]
    pub channel_creation: ChannelCreation,
    /// Comma-separated list of channels to suggest to clients that enable draft/auto-join.
    /// Example: "#general, #help, #dev"
    #[serde(default)]
    pub auto_join: Option<String>,
    /// One-line description of this server, shown by LINKS.
    #[serde(default = "default_server_description")]
    pub description: String,
    /// Allow REGISTER before the client has finished connecting. Advertised as
    /// `before-connect` in the draft/account-registration capability.
    #[serde(default = "default_register_before_connect")]
    pub register_before_connect: bool,
    /// Treat an account as having one continuing session: logging in takes the
    /// account's nick back from an earlier session and rejoins the channels it
    /// was in. Off by default — it disconnects the earlier session, which is
    /// what someone reconnecting after a dropped link wants and what someone
    /// with two clients open does not.
    #[serde(default)]
    pub persistent_sessions: bool,
    /// Let one account hold several connections at once — a desktop and a
    /// phone, say. They share a nick and a place in every channel; anything
    /// addressed to the user reaches all of them, while the answer to a command
    /// goes back to the connection that sent it. Off by default: on a server
    /// without accounts it does nothing, and it changes what a nick means.
    #[serde(default)]
    pub multiclient: bool,
    /// This server's identity on a linked network: a digit followed by two
    /// alphanumerics, unique among the servers that link together. Every user
    /// this server registers is given an id beginning with it, which is what
    /// makes a user nameable from another server while its nick is changing.
    ///
    /// Derived from the server name when unset, which is fine for one server
    /// and a coin toss for a network — set it before linking.
    #[serde(default)]
    pub sid: Option<String>,
    /// Which names count as the same name: `ascii` or `rfc1459`.
    ///
    /// `ascii` folds A–Z and nothing else, and is what a network started today
    /// should use. `rfc1459` also folds `[]\~` onto `{}|^`, which a network
    /// that has been running since the nineties cannot stop doing without
    /// renaming its channels. Every server on one network must agree.
    #[serde(default = "default_casemapping")]
    pub casemapping: String,
    /// Addresses to accept server links on. Never share a port with clients:
    /// the two speak different protocols and answer to different secrets.
    #[serde(default)]
    pub listen_links: Vec<String>,
    /// Addresses to accept server links on with TLS, using the certificate in
    /// `[tls]`. A link carries every private message that crosses it and the
    /// password that opened it, so this is what a link between two machines
    /// should be. The peer is asked for a certificate of its own, and which
    /// certificate it must be is the `fingerprint` in its `[[links]]` block.
    #[serde(default)]
    pub listen_links_tls: Vec<String>,
    /// A password every connection must send with PASS before registering.
    /// Stored in the clear on purpose: it is shared with everyone allowed on
    /// the server, so it is a door key, not a secret about any one person.
    #[serde(default)]
    pub password: Option<String>,
}

fn default_register_before_connect() -> bool {
    true
}

fn default_server_description() -> String {
    format!("rIRCd v{}", env!("CARGO_PKG_VERSION"))
}

/// Who may make a channel that does not exist yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelCreation {
    /// Anybody who can join can make one. What IRC has always done.
    Anyone,
    /// Only somebody logged in, so the channel has a founder from its first
    /// moment.
    Accounts,
    /// Only a network operator: a network whose channel list is decided rather
    /// than grown.
    Opers,
}

fn default_channel_creation() -> ChannelCreation {
    ChannelCreation::Anyone
}

fn default_nick_protection() -> bool {
    true
}
fn default_server_name() -> String {
    "rIRCd.local".into()
}
fn default_listen() -> Vec<String> {
    vec![":6667".into()]
}
fn default_motd() -> String {
    "Welcome to rIRCd!".into()
}
fn default_registration_timeout() -> u64 {
    60
}
fn default_ping_timeout() -> u64 {
    90
}
fn default_disconnect_timeout() -> u64 {
    150
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: default_server_name(),
            casemapping: default_casemapping(),
            listen: default_listen(),
            listen_tls: Vec::new(),
            listen_ws: Vec::new(),
            listen_wss: Vec::new(),
            motd: default_motd(),
            registration_timeout_secs: default_registration_timeout(),
            ping_timeout_secs: default_ping_timeout(),
            disconnect_timeout_secs: default_disconnect_timeout(),
            client_tag_deny: None,
            cloak_key: None,
            admin_name: None,
            admin_location: None,
            admin_email: None,
            nick_protection: default_nick_protection(),
            trusted_proxies: Vec::new(),
            channel_creation: default_channel_creation(),
            auto_join: None,
            description: default_server_description(),
            register_before_connect: default_register_before_connect(),
            persistent_sessions: false,
            multiclient: false,
            password: None,
            sid: None,
            listen_links: Vec::new(),
            listen_links_tls: Vec::new(),
        }
    }
}

/// One server this one may link to.
///
/// The two passwords are separate on purpose: each direction has its own
/// secret, so a leaked configuration does not let whoever holds it link in
/// both directions.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LinkConfig {
    /// The peer's server name, as it will announce itself.
    pub name: String,
    /// The peer's SID, checked on the handshake.
    pub sid: String,
    /// Where to reach the peer. Only needed to connect out.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default = "default_link_port")]
    pub port: u16,
    /// What this server sends.
    pub send_password: String,
    /// What this server expects from the peer.
    pub receive_password: String,
    /// Dial this peer over TLS.
    #[serde(default)]
    pub tls: bool,
    /// SHA-256 of the peer's certificate, lower-case hex, as `VERSION` and
    /// `WHOIS` print a client's.
    ///
    /// This is what says the server at the other end is the one meant, so a
    /// TLS link is refused without it: there is no list of certificate
    /// authorities here to fall back on, and an unchecked certificate proves
    /// only that somebody has a certificate. It is checked in both
    /// directions — dialling out, and answering a peer that dialled in.
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// Keep the link up, retrying with a widening delay when it drops.
    #[serde(default)]
    pub autoconnect: bool,
}

fn default_link_port() -> u16 {
    7000
}

// ─── Network ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NetworkConfig {
    #[serde(default = "default_network_name")]
    pub name: String,
    /// Optional URL to a network icon image (draft/network-icon; advertised as ICON= in ISUPPORT).
    #[serde(default)]
    pub icon: Option<String>,
}

fn default_network_name() -> String {
    "rIRCd".into()
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            name: default_network_name(),
            icon: None,
        }
    }
}

// ─── TLS ──────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct TlsConfig {
    pub cert: Option<String>,
    pub key: Option<String>,
    /// Request (but don't require) TLS client certificates for SASL EXTERNAL.
    #[serde(default)]
    pub client_certs: bool,
}

// ─── Limits ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LimitsConfig {
    #[serde(default = "default_max_channels")]
    pub max_channels_per_client: usize,
    /// How many channels one account may have registered to it at once.
    ///
    /// Creating a channel while logged in registers it, and a registration is
    /// a row that outlives the visit. Nothing else bounds how many of those one
    /// account may make: joining and leaving in a loop is a few hundred an hour
    /// through the ordinary flood allowance, and they stay until `[expiry]`
    /// takes them, which an operator may never have turned on.
    ///
    /// Past this many, a channel is still made and the person still gets `@` in
    /// it — it simply is not written down as theirs, and they are told why.
    /// 0 for no limit.
    #[serde(default = "default_max_channels_per_account")]
    pub max_channels_per_account: usize,
    /// Connections allowed from one address at a time; 0 for no limit.
    #[serde(default = "default_max_per_ip")]
    pub max_connections_per_ip: usize,
    /// New connections one address may make in a minute; 0 for no limit.
    ///
    /// The concurrent limit never sees a client that connects and hangs up
    /// in a loop, and each of those connections costs a handshake — a TLS
    /// one costs real work. An IPv6 address counts by its /64 here as it
    /// does everywhere: the smallest allocation anybody is given, and a
    /// client that picks a fresh address per connection is still one client.
    #[serde(default = "default_max_per_ip_per_minute")]
    pub max_connections_per_ip_per_minute: usize,
    /// Registrations one address may make in ten minutes; 0 for no limit.
    ///
    /// Each REGISTER is a hash, a row, and with `[email]` a message to an
    /// address the client chose. Thirty in ten minutes is an office behind one
    /// NAT on its first day; a hundred is a script. Read at each attempt, so a
    /// rehash changes it.
    #[serde(default = "default_max_registrations_per_ip")]
    pub max_registrations_per_ip: usize,
    /// Recipients one PRIVMSG, NOTICE, TAGMSG or KICK may name at once.
    /// Advertised as TARGMAX; a low number keeps one line from becoming a
    /// fan-out.
    #[serde(default = "default_max_targets")]
    pub max_targets: usize,
    /// Connections allowed in total; 0 for no limit.
    ///
    /// Ten thousand by default rather than none: every other limit here is
    /// per address, and an attacker with many addresses — anybody with IPv6
    /// has a great many /64s to rent — meets nothing until this one. It is
    /// a ceiling on the server, not a number anybody honest reaches by
    /// accident, and a server that does reach it wants to have decided so.
    #[serde(default = "default_max_clients")]
    pub max_clients: usize,
    /// Listeners where every client arrives from the same address — a Tor
    /// hidden service, or anything behind a local proxy.
    ///
    /// `max_connections_per_ip` cannot mean anything on such a listener: the
    /// addresses really are all the same, so the limit reads as "this many
    /// people may use the server through Tor at once". Naming the listener
    /// here counts its connections against the listener instead, capped by
    /// `max_clients_behind_one_address`.
    #[serde(default)]
    pub shared_address_listeners: Vec<String>,
    /// The cap that stands in for the per-address one on those listeners.
    /// 0 for no limit, which leaves only `max_clients`.
    #[serde(default = "default_max_behind_one_address")]
    pub max_clients_behind_one_address: usize,
    /// Users this server will hold on behalf of other servers; 0 for no limit.
    ///
    /// A link is trusted with what it says about its users, not with how many
    /// of them this server has room for. Every user a peer introduces is kept
    /// here for as long as it stays, and a peer that introduces them without
    /// end is not describing a network. Past this, further introductions are
    /// refused and logged; the link stays up.
    #[serde(default = "default_max_remote_users")]
    pub max_remote_users: usize,
    /// Servers this one will know about, its direct peers included; 0 for no
    /// limit. No network has more than a few hundred.
    #[serde(default = "default_max_servers")]
    pub max_servers: usize,
    /// Longest message body accepted, before tags. 512 is the protocol's own
    /// limit and the default; raising it lets clients send the long SASL
    /// responses and passwords that some do. Advertised as LINELEN.
    #[serde(default = "default_max_line_length")]
    pub max_line_length: usize,
    /// Commands a client may send back to back before being throttled.
    #[serde(default = "default_flood_burst")]
    pub flood_burst: f64,
    /// Commands per second the flood allowance refills at.
    #[serde(default = "default_flood_rate")]
    pub flood_rate: f64,
    /// Shortest password REGISTER will accept. Advertised to clients in the
    /// draft/account-registration capability, so the two cannot drift apart.
    #[serde(default = "default_min_password_length")]
    pub min_password_length: usize,
}

fn default_max_targets() -> usize {
    4
}

fn default_max_uploads_per_hour() -> usize {
    60
}
fn default_max_channels() -> usize {
    50
}

fn default_max_channels_per_account() -> usize {
    30
}
fn default_max_per_ip() -> usize {
    16
}
fn default_max_clients() -> usize {
    10_000
}
/// Thirty a minute: a person reconnecting after a bad network does it a
/// handful of times; a client on a broken auto-reconnect might reach this and
/// is better off being told to wait a minute than let loose on the server.
fn default_max_per_ip_per_minute() -> usize {
    30
}
fn default_max_registrations_per_ip() -> usize {
    30
}
/// How many may be behind one address before a shared listener is full.
///
/// Generous, because the whole point is that there is no way to tell one
/// person with many connections from many people with one each — and a number
/// that turns a hidden service away at sixteen would be the bug this setting
/// exists to fix. It is a ceiling on the door rather than a rule about people.
fn default_max_behind_one_address() -> usize {
    256
}
/// Generous, because a real large network is real. It is a ceiling on a lie,
/// not a rule about people.
fn default_max_remote_users() -> usize {
    250_000
}
fn default_max_servers() -> usize {
    512
}
fn default_max_line_length() -> usize {
    crate::protocol::DEFAULT_MAX_MESSAGE_BODY
}
fn default_flood_burst() -> f64 {
    10.0
}
fn default_flood_rate() -> f64 {
    1.0
}
fn default_min_password_length() -> usize {
    6
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_channels_per_client: default_max_channels(),
            max_channels_per_account: default_max_channels_per_account(),
            max_targets: default_max_targets(),
            max_connections_per_ip: default_max_per_ip(),
            max_clients: default_max_clients(),
            max_connections_per_ip_per_minute: default_max_per_ip_per_minute(),
            max_registrations_per_ip: default_max_registrations_per_ip(),
            shared_address_listeners: Vec::new(),
            max_clients_behind_one_address: default_max_behind_one_address(),
            max_remote_users: default_max_remote_users(),
            max_servers: default_max_servers(),
            max_line_length: default_max_line_length(),
            flood_burst: default_flood_burst(),
            flood_rate: default_flood_rate(),
            min_password_length: default_min_password_length(),
        }
    }
}

// ─── Opers ────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OperConfig {
    pub name: String,
    pub hostmask: Option<String>,
    /// bcrypt, from `rircd genpasswd`. May be empty when `certfp` is set:
    /// the certificate is then the whole proof.
    #[serde(default)]
    pub password_hash: String,
    /// SHA-256 fingerprint of the TLS client certificate this operator must
    /// present, as `openssl x509 -noout -sha256 -fingerprint` prints it (the
    /// colons are optional). With a password too, both are required.
    #[serde(default)]
    pub certfp: Option<String>,
    /// Refuse OPER over a connection that is not TLS, so the password never
    /// crosses a wire in the clear.
    #[serde(default)]
    pub require_tls: bool,
    /// What this operator may do: any of "kill", "ban", "rehash", "die",
    /// "sethost", "wallops". Omit for all of them.
    #[serde(default)]
    pub privileges: Option<Vec<String>>,
}

/// One thing an operator may be allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperPrivilege {
    Kill,
    Ban,
    Rehash,
    Die,
    SetHost,
    Wallops,
    /// Acting on a channel that is not theirs: taking one off its founder and
    /// giving it to somebody else. Separate from `ban`, because keeping the
    /// network orderly and deciding who owns a room are different jobs, and an
    /// operator trusted with one is not automatically trusted with the other.
    Channels,
    /// Dialling and dropping links to other servers. The shape of the network
    /// is a bigger thing to be trusted with than any one user on it.
    Links,
}

impl OperPrivilege {
    pub fn name(self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::Ban => "ban",
            Self::Rehash => "rehash",
            Self::Die => "die",
            Self::SetHost => "sethost",
            Self::Wallops => "wallops",
            Self::Channels => "channels",
            Self::Links => "links",
        }
    }
}

impl OperConfig {
    /// An operator with no `privileges` list may do everything, which is how
    /// every operator behaved before the list existed.
    pub fn may(&self, privilege: OperPrivilege) -> bool {
        match self.privileges {
            None => true,
            Some(ref list) => list
                .iter()
                .any(|p| p.eq_ignore_ascii_case(privilege.name())),
        }
    }
}

// ─── Methods ──────────────────────────────────────────────────────────────────

impl Config {
    /// Queue a history row for `target` (a channel, or a direct-conversation key).
    ///
    /// Returns immediately: history is written by a background task, so a
    /// database round-trip never delays delivering the message.
    pub fn record_history(
        &self,
        target: &str,
        source: &str,
        text: &str,
        msgid: Option<&str>,
        command: &str,
    ) {
        self.record_history_at(
            target,
            source,
            text,
            msgid,
            command,
            &crate::protocol::server_time_now(),
        );
    }

    /// Record history with the timestamp the message was already stamped with.
    ///
    /// A message is sent once, so it happened at one time. Taking a fresh
    /// reading here would give the copy in history a different `time` from the
    /// copy the clients received, whenever the two readings fall either side of
    /// a millisecond — and a client replaying history would see a message it
    /// already has, at a time it never had.
    pub fn record_history_at(
        &self,
        target: &str,
        source: &str,
        text: &str,
        msgid: Option<&str>,
        command: &str,
        ts: &str,
    ) {
        if let Some(ref writer) = self.history {
            writer.append(crate::persist::HistoryWrite {
                target: target.to_string(),
                source: source.to_string(),
                text: text.to_string(),
                msgid: msgid.map(String::from),
                command: command.to_string(),
                ts: ts.to_string(),
            });
        }
    }

    /// Wait for queued history to reach the database, before reading or changing
    /// it by msgid.
    pub async fn flush_history(&self) {
        if let Some(ref writer) = self.history {
            writer.flush().await;
        }
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls.cert.is_some() && self.tls.key.is_some()
    }

    /// Port of the first TLS listener, when TLS is configured. Used to advertise
    /// `sts=port=<N>` to plaintext clients.
    pub fn tls_port(&self) -> Option<u16> {
        if !self.tls_enabled() {
            return None;
        }
        self.server
            .listen_tls
            .first()
            .and_then(|addr| addr.rsplit(':').next())
            .and_then(|p| p.parse().ok())
    }
}

// ─── Load / init ──────────────────────────────────────────────────────────────

impl Config {
    /// Refuse a configuration that cannot mean what it says.
    ///
    /// Checked at load rather than at use, because the answer does not depend
    /// on anything that happens later and an operator who has got this wrong
    /// wants to know at once — not the first time a link is dialled.
    pub fn check(&self) -> anyhow::Result<()> {
        for link in &self.links {
            if link.tls && link.fingerprint.is_none() {
                anyhow::bail!(
                    "[[links]] {}: tls = true needs a fingerprint. There is no \
                     list of certificate authorities here, so without one this \
                     server would encrypt the link to whoever answered rather \
                     than to that peer. Take it from the peer with: openssl \
                     x509 -in <cert> -noout -sha256 -fingerprint",
                    link.name
                );
            }
            if let Some(ref fp) = link.fingerprint {
                let cleaned = fp.replace(':', "");
                if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
                    anyhow::bail!(
                        "[[links]] {}: fingerprint is not a SHA-256 — expected \
                         64 hex characters, got {}",
                        link.name,
                        fp
                    );
                }
            }
        }
        // A shared-address listener that names no real listener is a typo, and
        // a silent one: the hidden service it was meant for stays capped at
        // `max_connections_per_ip`, which is the whole problem it was written
        // to solve, and nothing says so.
        for named in &self.limits.shared_address_listeners {
            let wanted = crate::client::normalise_listen(named);
            let listens_there = self
                .server
                .listen
                .iter()
                .chain(&self.server.listen_tls)
                .chain(&self.server.listen_ws)
                .chain(&self.server.listen_wss)
                .any(|addr| crate::client::normalise_listen(addr) == wanted);
            if !listens_there {
                anyhow::bail!(
                    "shared_address_listeners names {named}, which this server does \
                     not listen on. It has to match a listen, listen_tls, listen_ws \
                     or listen_wss address exactly, or the listener it was meant for \
                     keeps the per-address limit."
                );
            }
        }
        if !self.server.listen_links_tls.is_empty() && !self.tls_enabled() {
            anyhow::bail!("listen_links_tls needs a certificate: set cert and key under [tls]");
        }
        Ok(())
    }
}

pub fn load(path: &Path) -> anyhow::Result<Config> {
    let content = fs::read_to_string(path)?;
    let config: Config = toml::from_str(&content)?;
    config.check()?;
    Ok(config)
}

/// Path to the PID file for a given config path.
pub fn pidfile_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new(DEFAULT_CONFIG_DIR))
        .join("rircd.pid")
}

// ─── Interactive init helpers ─────────────────────────────────────────────────

fn prompt(label: &str, default: &str) -> String {
    if default.is_empty() {
        print!("  {}: ", label);
    } else {
        print!("  {} [{}]: ", label, default);
    }
    io::stdout().flush().unwrap();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).unwrap();
    let s = s.trim().to_string();
    if s.is_empty() {
        default.to_string()
    } else {
        s
    }
}

fn prompt_bool(label: &str, default: bool) -> bool {
    let hint = if default { "Y/n" } else { "y/N" };
    print!("  {} [{}]: ", label, hint);
    io::stdout().flush().unwrap();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).unwrap();
    let s = s.trim().to_lowercase();
    if s.is_empty() {
        default
    } else {
        s.starts_with('y')
    }
}

fn prompt_password_twice(label: &str) -> String {
    loop {
        let p1 = rpassword::prompt_password(format!("  {}: ", label)).unwrap_or_default();
        let p2 = rpassword::prompt_password(format!("  {} (confirm): ", label)).unwrap_or_default();
        if p1 == p2 {
            return p1;
        }
        println!("  Passwords do not match, try again.");
    }
}

/// Initialise /etc/rIRCd with an interactively generated config.toml.
/// Users, channels, and history are stored in the database — no extra files needed.
pub fn init_config_dir(dir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(dir)?;
    let config_path = dir.join("config.toml");

    if config_path.exists() {
        println!("{} already exists.", config_path.display());
        print!("  Overwrite it? [y/N]: ");
        io::stdout().flush().unwrap();
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).unwrap();
        if !s.trim().to_lowercase().starts_with('y') {
            println!("Keeping existing config. Run: rircd run");
            return Ok(());
        }
    }

    println!("\nrIRCd interactive setup");
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("Press Enter to accept the [default] value.\n");

    // ── Server ────────────────────────────────────────────────────────────────
    println!("[Server]");
    let server_name = prompt("Server hostname", "irc.example.com");
    let network_name = prompt("Network name", "rIRCd");
    let plain_port = prompt("Plain-text IRC port", "6667");
    let motd_line = prompt("Message of the day", "Welcome to rIRCd!");

    // ── TLS ───────────────────────────────────────────────────────────────────
    println!("\n[TLS]");
    let want_tls = prompt_bool("Enable TLS listener?", false);
    let (tls_port, tls_cert, tls_key) = if want_tls {
        let port = prompt("TLS port", "6697");
        let cert = prompt("Path to certificate (PEM)", "/etc/rIRCd/cert.pem");
        let key = prompt("Path to private key (PEM)", "/etc/rIRCd/key.pem");
        (Some(port), Some(cert), Some(key))
    } else {
        (None, None, None)
    };

    // ── Database ──────────────────────────────────────────────────────────────
    println!("\n[Database]");
    println!("  (rIRCd requires MariaDB/MySQL for user accounts and channel history.)");
    let db_host = prompt("Database host", "localhost");
    let db_port = prompt("Database port", "3306");
    let db_name = prompt("Database name", "rircdb");
    let db_user = prompt("Database user", "rirc");
    let db_pass = rpassword::prompt_password("  Database password: ").unwrap_or_default();

    // ── Email verification ────────────────────────────────────────────────────
    println!("\n[Email verification]");
    println!("  (Requires accounts registered with REGISTER to confirm an address with VERIFY.)");
    let want_email = prompt_bool("Enable email verification?", false);
    let email_block = if want_email {
        let smtp_host = prompt("SMTP host", "smtp.example.com");
        let smtp_port = prompt("SMTP port", "587");
        let encryption = prompt("Connection security (starttls/tls/none)", "starttls");
        let from = prompt(
            "From address",
            &format!("{} <noreply@{}>", network_name, server_name),
        );
        let smtp_user = prompt("SMTP username (blank for none)", "");
        let smtp_pass = if smtp_user.is_empty() {
            String::new()
        } else {
            rpassword::prompt_password("  SMTP password: ").unwrap_or_default()
        };
        let credentials = if smtp_user.is_empty() {
            String::new()
        } else {
            format!(
                "smtp_user = \"{}\"\nsmtp_password = \"{}\"\n",
                smtp_user, smtp_pass
            )
        };
        format!(
            "\n[email]\nsmtp_host = \"{}\"\nsmtp_port = {}\nencryption = \"{}\"\nfrom = \"{}\"\n{}",
            smtp_host, smtp_port, encryption, from, credentials
        )
    } else {
        String::new()
    };

    // ── IRC Operator ──────────────────────────────────────────────────────────
    println!("\n[IRC Operator]");
    let want_oper = prompt_bool("Create an IRC operator account?", true);
    let oper_block = if want_oper {
        let oper_name = prompt("Operator name", "admin");
        let oper_pass = prompt_password_twice("Operator password");
        if oper_pass.is_empty() {
            println!("  Empty password, skipping operator creation.");
            String::new()
        } else {
            match hash(&oper_pass, DEFAULT_COST) {
                Ok(h) => format!(
                    "\n[[opers]]\nname = \"{}\"\nhostmask = \"*\"\npassword_hash = \"{}\"\n",
                    oper_name, h
                ),
                Err(e) => {
                    println!("  Failed to hash password ({}), skipping oper.", e);
                    String::new()
                }
            }
        }
    } else {
        String::new()
    };

    // ── Assemble config ───────────────────────────────────────────────────────
    let listen_tls_line = match &tls_port {
        Some(p) => format!("\nlisten_tls = [\":{}\"]", p),
        None => String::new(),
    };
    let tls_block = match (&tls_cert, &tls_key) {
        (Some(cert), Some(key)) => format!("\n[tls]\ncert = \"{}\"\nkey  = \"{}\"\n", cert, key),
        _ => String::new(),
    };

    let config_content = format!(
        r#"# rIRCd configuration — generated by `rircd init`
# https://github.com/KaraZajac/rIRCd

[server]
name = "{server_name}"
listen = [":{plain_port}"]{listen_tls_line}
motd = """
{motd_line}
"""

registration_timeout_secs = 60
ping_timeout_secs = 90
disconnect_timeout_secs = 150
# A password every connection must send with PASS before it can register.
# Leave it out for a server anyone may connect to.
# password = "choose-something"
# One account, several connections at once (a desktop and a phone). They share
# a nick and one place in every channel.
# multiclient = true

[network]
name = "{network_name}"

[database]
host = "{db_host}"
port = {db_port}
user = "{db_user}"
password = "{db_pass}"
database = "{db_name}"
{tls_block}
[limits]
max_channels_per_client = 50
max_line_length = 8191
# Recipients one PRIVMSG, NOTICE, TAGMSG or KICK may name at once.
max_targets = 4
{email_block}{oper_block}"#
    );

    fs::write(&config_path, &config_content)?;

    println!("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("Config written to {}", config_path.display());
    println!("The database schema is created automatically on first startup.");
    println!("\nStart the server with:  rircd run");
    Ok(())
}

pub fn genpasswd() -> anyhow::Result<()> {
    let password = rpassword::prompt_password("Enter password: ").unwrap_or_else(|_| {
        print!("Enter password: ");
        io::stdout().flush().unwrap();
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).unwrap();
        s.trim().to_string()
    });

    let hash = hash(password, DEFAULT_COST)?;
    println!("{}", hash);
    Ok(())
}

// ─── Process management ───────────────────────────────────────────────────────

fn read_pidfile(pidfile: &Path) -> Option<nix::unistd::Pid> {
    let s = fs::read_to_string(pidfile).ok()?;
    let pid: i32 = s.trim().parse().ok()?;
    if pid <= 0 {
        return None;
    }
    Some(nix::unistd::Pid::from_raw(pid))
}

pub fn stop_cmd(config_path: &Path) -> anyhow::Result<()> {
    let pidfile = pidfile_path(config_path);
    let pid = read_pidfile(&pidfile).ok_or_else(|| {
        anyhow::anyhow!(
            "No PID file at {} (is the server running?)",
            pidfile.display()
        )
    })?;

    #[cfg(unix)]
    {
        use nix::sys::signal::{kill, Signal};
        kill(pid, Signal::SIGTERM)?;
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        anyhow::bail!("rircd stop is only supported on Unix");
    }

    println!("Sent SIGTERM to rIRCd (PID {})", pid);
    Ok(())
}

pub fn status_cmd(config_path: &Path) -> anyhow::Result<()> {
    let pidfile = pidfile_path(config_path);
    let pid = match read_pidfile(&pidfile) {
        Some(p) => p,
        None => {
            println!(
                "rIRCd is not running (no PID file at {})",
                pidfile.display()
            );
            return Ok(());
        }
    };

    #[cfg(unix)]
    {
        use nix::sys::signal::kill;
        match kill(pid, None) {
            Ok(()) => println!("rIRCd is running (PID {})", pid),
            Err(nix::errno::Errno::ESRCH) => println!("rIRCd is not running (stale PID file)"),
            Err(e) => println!("rIRCd status: {} (PID {})", e, pid),
        }
    }
    #[cfg(not(unix))]
    {
        println!(
            "rIRCd status: PID file present (PID {}), run only supported on Unix",
            pid
        );
    }

    Ok(())
}
