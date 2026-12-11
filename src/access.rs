//! Named-graph and service-scope access control (`subtexture 0.6.0`).
//!
//! Once [`crate::verify`] has answered *who is asking*, this module answers
//! *may they read this named graph* (and, when a service is acting on their
//! behalf, *does its grant carry the required scope*).
//!
//! Every named graph in a Subtexture store describes itself in the store's
//! unnamed metadata graph:
//!
//! - `subtexture:owner`: the Soul IRI of the graph's owner; always allowed.
//! - `subtexture:visibility`: `"private"` (default when omitted), `"shared"`,
//!   or `"public"`.
//! - `subtexture:readableBy`: when `"shared"`, zero or more Soul IRIs
//!   (`https://subtexture.org/acme/owl/soul/Soul/owl`) or squad IRIs
//!   (`https://subtexture.org/acme`).
//!
//! In addition, the machine's recorded [`Owner`] (`owner.json`)
//! may read every graph on the machine.

use crate::keyring::Owner;
use crate::verify::{www_authenticate_insufficient_scope, Caller, AUDIENCE, PLATFORM_ROOT};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// Stack-wide authorization enforcement mode (`~/.config/subtexture/config.toml`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// Local studio default: unauthenticated loopback reads and writes are
    /// allowed while invalid/expired tokens still return `401` and shadow
    /// checks can record what `Enforced` would refuse.
    #[default]
    Permissive,
    /// Strict multi-agent zero-trust mode: every store read, media fetch,
    /// vector dump, and write requires a verified Ed25519 token and passes
    /// store/graph ownership, `readableBy`, and service-grant scope checks.
    Enforced,
}

impl AuthMode {
    /// Parse `"permissive"` or `"enforced"`. Unknown strings return `Err` so a
    /// typo never silently downgrades an enforced installation.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            "permissive" => Ok(AuthMode::Permissive),
            "enforced" => Ok(AuthMode::Enforced),
            other => Err(Error(format!(
                "unknown auth_mode {other:?}; expected \"permissive\" or \"enforced\""
            ))),
        }
    }

    /// Canonical string representation (`"permissive"` or `"enforced"`).
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMode::Permissive => "permissive",
            AuthMode::Enforced => "enforced",
        }
    }

    /// Whether strict token and graph enforcement is active.
    pub fn is_enforced(self) -> bool {
        matches!(self, AuthMode::Enforced)
    }
}

/// Access policy recorded in `subtexture:visibility` on a named graph.
/// Defaults to [`Visibility::Private`] when omitted on the graph description.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    /// Only the graph's `owner` (and the machine's `Owner`) may read. Default
    /// when `subtexture:visibility` is absent.
    #[default]
    Private,
    /// Readable by `owner`, the machine's `Owner`, and any Soul or squad listed
    /// in `subtexture:readableBy`.
    Shared,
    /// Readable by anyone, including an unidentified caller (`None`).
    Public,
}

impl Visibility {
    /// Parse an optional `subtexture:visibility` literal. `None` becomes
    /// [`Visibility::Private`]; an unknown string returns `Err` so a misspelled
    /// value never fails open or silently changes policy.
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value {
            None | Some("private") => Ok(Visibility::Private),
            Some("shared") => Ok(Visibility::Shared),
            Some("public") => Ok(Visibility::Public),
            Some(other) => Err(Error(format!(
                "unknown visibility {other:?}; expected \"private\", \"shared\" or \"public\""
            ))),
        }
    }

    /// Canonical RDF literal (`"private"`, `"shared"`, or `"public"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Visibility::Private => "private",
            Visibility::Shared => "shared",
            Visibility::Public => "public",
        }
    }
}

/// Access metadata of one named graph, read from its description in the store's
/// unnamed graph.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphAccess<'a> {
    /// Value of `subtexture:owner` on the graph, if present.
    pub owner: Option<&'a str>,
    /// Value of `subtexture:visibility` (`Visibility::Private` when omitted).
    pub visibility: Visibility,
    /// Values of `subtexture:readableBy` (Soul IRIs and/or squad IRIs).
    pub readable_by: &'a [&'a str],
}

/// Why access to a graph or route was refused, distinguishing HTTP `401` from
/// `403`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denial {
    /// `401 Unauthorized`: the caller sent no token (`None`), and the graph is
    /// not `public`.
    Unauthenticated(String),
    /// `403 Forbidden`: the caller is identified, and neither owns nor is
    /// granted access to this graph.
    Forbidden(String),
    /// `403 Forbidden`: the caller is acting through a service whose grant does
    /// not carry the required scope word.
    InsufficientScope { required: String, reason: String },
}

impl Denial {
    /// Corresponding HTTP status code (`401` for `Unauthenticated`, `403` for
    /// `Forbidden` and `InsufficientScope`).
    pub fn http_status(&self) -> u16 {
        match self {
            Denial::Unauthenticated(_) => 401,
            Denial::Forbidden(_) | Denial::InsufficientScope { .. } => 403,
        }
    }

    /// Plain-language reason suitable for a JSON error body.
    pub fn reason(&self) -> &str {
        match self {
            Denial::Unauthenticated(msg) | Denial::Forbidden(msg) => msg,
            Denial::InsufficientScope { reason, .. } => reason,
        }
    }

    /// RFC 6750 `WWW-Authenticate` response header value, when applicable (`401`
    /// prompt for a Bearer token, or `403` `insufficient_scope`).
    pub fn www_authenticate(&self) -> Option<String> {
        match self {
            Denial::Unauthenticated(_) => Some(format!("Bearer realm=\"{AUDIENCE}\"")),
            Denial::InsufficientScope { required, .. } => {
                Some(www_authenticate_insufficient_scope(required))
            }
            Denial::Forbidden(_) => None,
        }
    }
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for Denial {}

/// Require that an identified caller's token permits `required_scope` (such as
/// `"syrinx:read"`, `"pan:read"`, or `"pan:write"`).
///
/// An identity acting for itself (`caller.scope == None`) always passes; a
/// service acting under a grant passes only if its grant lists `required_scope`.
pub fn require_scope(caller: &Caller, required_scope: &str) -> std::result::Result<(), Denial> {
    if caller.allows_scope(required_scope) {
        return Ok(());
    }
    let actor = caller.actor.as_deref().unwrap_or("service");
    Err(Denial::InsufficientScope {
        required: required_scope.to_string(),
        reason: format!(
            "the grant for {actor} does not include the required scope {required_scope:?}"
        ),
    })
}

/// Check whether `caller` may read a named graph described by `graph`, given
/// the machine's optional `machine_owner` (`owner.json`).
///
/// Rules (`subtexture 0.6.0`, Spec Section 12.2):
///
/// 1. `Visibility::Public`: allowed for everyone, including `caller == None`.
/// 2. `caller == None` on a `Private` or `Shared` graph: refused with
///    [`Denial::Unauthenticated`] (`401`).
/// 3. Machine owner (`machine_owner.matches(caller)`): allowed.
/// 4. Graph owner (`graph.owner == Some(caller.subject)`): allowed.
/// 5. `Visibility::Shared`: allowed if `graph.readable_by` contains
///    `caller.subject` or the caller's squad IRI (`https://subtexture.org/{squad}`).
/// 6. Everything else: refused with [`Denial::Forbidden`] (`403`).
pub fn check_read(
    caller: Option<&Caller>,
    graph: &GraphAccess<'_>,
    machine_owner: Option<&Owner>,
) -> std::result::Result<(), Denial> {
    if graph.visibility == Visibility::Public {
        return Ok(());
    }
    let Some(caller) = caller else {
        return Err(Denial::Unauthenticated(
            "this graph is not public; send Authorization: Bearer <token>".into(),
        ));
    };
    if machine_owner.is_some_and(|mo| mo.matches(caller)) {
        return Ok(());
    }
    let caller_sub = crate::verify::canonical_platform_iri(&caller.subject);
    if graph
        .owner
        .map(crate::verify::canonical_platform_iri)
        .as_deref()
        == Some(caller_sub.as_str())
    {
        return Ok(());
    }
    if graph.visibility == Visibility::Shared {
        let squad_iri = caller.squad_iri();
        let listed = graph.readable_by.iter().any(|entry| {
            let norm = crate::verify::canonical_platform_iri(entry);
            norm == caller_sub
                || squad_iri
                    .as_deref()
                    .is_some_and(|sq| norm.trim_end_matches('/') == sq)
        });
        if listed {
            return Ok(());
        }
    }
    Err(Denial::Forbidden(format!(
        "{} is not permitted to read this {} graph",
        caller.subject,
        graph.visibility.as_str()
    )))
}

/// Non-data `NamedGraph` ACL descriptor served on `GET /{app}/stores` (under
/// `graphs: [...]`) or `GET /{app}/{org}/{store}/graphs` so federation routers
/// such as `syrinx` learn graph ownership and visibility without requiring
/// unauthenticated `/sparql` queries or superuser tokens.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphDescriptor {
    /// Full IRI of the named graph.
    pub graph: String,
    /// Optional ontology class or short graph kind (e.g. `"now"`, `"transcript"`, `"media"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Value of `subtexture:owner` (defaults to the owning store's Soul IRI when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Access policy (`"private"`, `"shared"`, or `"public"`).
    #[serde(default)]
    pub visibility: Visibility,
    /// Allowed Soul IRIs or squad IRIs when `visibility` is `"shared"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readable_by: Vec<String>,
}

impl GraphDescriptor {
    /// Check whether `caller` may read this graph descriptor, using
    /// `fallback_owner` when `self.owner` is `None`.
    pub fn check_read_with_owner(
        &self,
        caller: Option<&Caller>,
        fallback_owner: Option<&str>,
        machine_owner: Option<&Owner>,
    ) -> std::result::Result<(), Denial> {
        let refs: Vec<&str> = self.readable_by.iter().map(String::as_str).collect();
        let access = GraphAccess {
            owner: self.owner.as_deref().or(fallback_owner),
            visibility: self.visibility,
            readable_by: &refs,
        };
        check_read(caller, &access, machine_owner)
    }
}

/// Canonical identity of a store served by a Subtexture daemon, used for
/// store-level read/write ownership checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreIdentity<'a> {
    /// Squad or organization shortname (e.g. `"alpha"` or `"local"`).
    pub org: &'a str,
    /// Store or familiar shortname (e.g. `"alice"`).
    pub store: &'a str,
    /// Optional 40-hex genesis commit SHA of the store's repository.
    pub genesis: Option<&'a str>,
}

impl<'a> StoreIdentity<'a> {
    /// Construct a `StoreIdentity` for `{org}/{store}`.
    pub const fn new(org: &'a str, store: &'a str) -> Self {
        Self {
            org,
            store,
            genesis: None,
        }
    }

    /// Attach the store's 40-hex first-commit SHA when known.
    pub const fn with_genesis(mut self, genesis: Option<&'a str>) -> Self {
        self.genesis = genesis;
        self
    }

    /// Canonical Soul IRI (`https://subtexture.org/{org}/{store}/soul/Soul/{store}`)
    /// for the identity owning this store.
    pub fn owner_soul_iri(&self) -> String {
        format!(
            "{PLATFORM_ROOT}{}/{}/soul/Soul/{}",
            self.org, self.store, self.store
        )
    }

    /// Whether `caller` proves ownership of this store (matched by stable
    /// 40-hex `genesis` when known on the store, or by `(squad, username)` /
    /// store-scoped Soul IRI).
    pub fn matches_caller(&self, caller: &Caller) -> bool {
        if let Some(g) = self.genesis.filter(|s| !s.is_empty()) {
            if caller.genesis == g {
                return true;
            }
        }
        if caller.squad.as_deref() == Some(self.org)
            && caller.username.as_deref() == Some(self.store)
        {
            return true;
        }
        crate::verify::canonical_platform_iri(&caller.subject) == self.owner_soul_iri()
    }
}

/// Evaluate strict (`Enforced`-equivalent) read permission on `store` and its
/// `graphs`. Useful both for enforcing reads under [`AuthMode::Enforced`] and
/// for recording shadow `would_refuse` telemetry under [`AuthMode::Permissive`].
///
/// Rules:
/// 1. When `caller` is `Some(c)`, `require_scope(c, required_scope)` must pass.
/// 2. Machine `Owner` and the store's own identity (`store.matches_caller(c)`)
///    may read every graph in the store.
/// 3. When `graphs` is empty, the store is treated as a single `Private` graph
///    owned by `store.owner_soul_iri()`.
/// 4. Otherwise, access succeeds if at least one graph in `graphs` permits
///    `caller` via [`GraphDescriptor::check_read_with_owner`].
pub fn evaluate_store_read(
    caller: Option<&Caller>,
    store: &StoreIdentity<'_>,
    graphs: &[GraphDescriptor],
    required_scope: &str,
    machine_owner: Option<&Owner>,
) -> std::result::Result<(), Denial> {
    if let Some(c) = caller {
        require_scope(c, required_scope)?;
        if machine_owner.is_some_and(|mo| mo.matches(c)) || store.matches_caller(c) {
            return Ok(());
        }
    }
    let owner_iri = store.owner_soul_iri();
    if graphs.is_empty() {
        let default_graph = GraphAccess {
            owner: Some(owner_iri.as_str()),
            visibility: Visibility::Private,
            readable_by: &[],
        };
        return check_read(caller, &default_graph, machine_owner);
    }
    let mut first_denial = None;
    for g in graphs {
        match g.check_read_with_owner(caller, Some(owner_iri.as_str()), machine_owner) {
            Ok(()) => return Ok(()),
            Err(d) => {
                first_denial.get_or_insert(d);
            }
        }
    }
    Err(first_denial.unwrap_or_else(|| {
        Denial::Forbidden(format!(
            "no graph in {}/{} is readable by caller",
            store.org, store.store
        ))
    }))
}

/// Mode-aware store read gate: allows reads under [`AuthMode::Permissive`] and
/// enforces [`evaluate_store_read`] under [`AuthMode::Enforced`].
pub fn check_store_read(
    mode: AuthMode,
    caller: Option<&Caller>,
    store: &StoreIdentity<'_>,
    graphs: &[GraphDescriptor],
    required_scope: &str,
    machine_owner: Option<&Owner>,
) -> std::result::Result<(), Denial> {
    match mode {
        AuthMode::Permissive => Ok(()),
        AuthMode::Enforced => {
            evaluate_store_read(caller, store, graphs, required_scope, machine_owner)
        }
    }
}

/// Return the subset of `graphs` in `store` that `caller` is permitted to read
/// under `mode`, preventing a peer with access to one `"shared"` named graph
/// from reading sibling `"private"` named graphs in the same store.
///
/// Returns `Err(Denial)` in [`AuthMode::Enforced`] when the caller's service
/// scope is insufficient or when zero graphs in `graphs` are readable.
pub fn permitted_graphs<'a>(
    mode: AuthMode,
    caller: Option<&Caller>,
    store: &StoreIdentity<'_>,
    graphs: &'a [GraphDescriptor],
    required_scope: &str,
    machine_owner: Option<&Owner>,
) -> std::result::Result<Vec<&'a GraphDescriptor>, Denial> {
    if mode == AuthMode::Permissive {
        return Ok(graphs.iter().collect());
    }
    if let Some(c) = caller {
        require_scope(c, required_scope)?;
        if machine_owner.is_some_and(|mo| mo.matches(c)) || store.matches_caller(c) {
            return Ok(graphs.iter().collect());
        }
    }
    let owner_iri = store.owner_soul_iri();
    if graphs.is_empty() {
        evaluate_store_read(caller, store, graphs, required_scope, machine_owner)?;
        return Ok(Vec::new());
    }
    let mut allowed = Vec::new();
    let mut first_denial = None;
    for g in graphs {
        match g.check_read_with_owner(caller, Some(owner_iri.as_str()), machine_owner) {
            Ok(()) => allowed.push(g),
            Err(d) => {
                first_denial.get_or_insert(d);
            }
        }
    }
    if allowed.is_empty() {
        return Err(first_denial.unwrap_or_else(|| {
            Denial::Forbidden(format!(
                "no graph in {}/{} is readable by caller",
                store.org, store.store
            ))
        }));
    }
    Ok(allowed)
}

/// Mode-aware store mutation gate (`/put`, `/trials`, `/enqueue`, `/sync`, etc.):
///
/// - Under [`AuthMode::Permissive`]: an unauthenticated loopback request
///   (`caller == None`) is allowed; if a token *is* presented, it must still
///   carry `required_scope` (when a service token) and belong to the store's
///   owner or the machine `Owner`, so one familiar's authenticated tool call
///   never mutates another familiar's store.
/// - Under [`AuthMode::Enforced`]: `caller == None` is refused with `401`,
///   service tokens must carry `required_scope`, and only the store's owner or
///   the machine `Owner` may write (`403` for all peers, including squadmates).
pub fn check_store_write(
    mode: AuthMode,
    caller: Option<&Caller>,
    store: &StoreIdentity<'_>,
    required_scope: &str,
    machine_owner: Option<&Owner>,
) -> std::result::Result<(), Denial> {
    let Some(c) = caller else {
        return match mode {
            AuthMode::Permissive => Ok(()),
            AuthMode::Enforced => Err(Denial::Unauthenticated(format!(
                "writing to {}/{} requires Authorization: Bearer <token>",
                store.org, store.store
            ))),
        };
    };
    require_scope(c, required_scope)?;
    if machine_owner.is_some_and(|mo| mo.matches(c)) || store.matches_caller(c) {
        return Ok(());
    }
    Err(Denial::Forbidden(format!(
        "{}/{} may only be modified by its owner or this machine's owner; token subject is {}",
        store.org, store.store, c.subject
    )))
}

/// Mode-aware administrative gate (`POST /{app}/shutdown`, global sync):
///
/// - Under [`AuthMode::Permissive`] with `caller == None`: allowed on loopback.
/// - Otherwise requires the machine `Owner`'s own token (`caller.actor == None`;
///   a service token never shuts down a daemon).
pub fn check_machine_owner(
    mode: AuthMode,
    caller: Option<&Caller>,
    machine_owner: Option<&Owner>,
) -> std::result::Result<(), Denial> {
    let Some(c) = caller else {
        return match mode {
            AuthMode::Permissive => Ok(()),
            AuthMode::Enforced => Err(Denial::Unauthenticated(
                "this administrative route requires the machine owner's Authorization: Bearer <token>"
                    .into(),
            )),
        };
    };
    if c.actor.is_some() {
        return Err(Denial::Forbidden(
            "this administrative route requires the machine owner's own token, not a service token"
                .into(),
        ));
    }
    let Some(mo) = machine_owner else {
        return Err(Denial::Forbidden(
            "no machine owner is recorded in owner.json".into(),
        ));
    };
    if mo.matches(c) {
        Ok(())
    } else {
        Err(Denial::Forbidden(format!(
            "this administrative route is restricted to the machine owner; token subject is {}",
            c.subject
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::SubtexturePaths;

    fn sample_caller(
        squad: &str,
        user: &str,
        genesis: &str,
        actor: Option<&str>,
        scope: Option<&[&str]>,
    ) -> Caller {
        Caller {
            subject: format!("https://subtexture.org/{squad}/{user}/soul/Soul/{user}"),
            genesis: genesis.to_string(),
            username: Some(user.to_string()),
            squad: Some(squad.to_string()),
            actor: actor.map(str::to_string),
            scope: scope.map(|s| s.iter().map(|w| (*w).to_string()).collect()),
            expires: 9_999_999_999,
        }
    }

    #[test]
    fn auth_mode_parses_config_toml_and_rejects_typos() {
        let dir = std::env::temp_dir().join(format!("tessera-authmode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg_dir = dir.join(".config/subtexture");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let paths = SubtexturePaths::for_home(&dir);

        // Missing config.toml defaults to Permissive.
        assert_eq!(paths.auth_mode_from_file().unwrap(), AuthMode::Permissive);

        // Enforced with inline comment and [ports] table below.
        std::fs::write(
            paths.global_config_file(),
            "# comment\nauth_mode = \"enforced\" # strict\n[ports]\nsyrinx = 7405\n",
        )
        .unwrap();
        assert_eq!(paths.auth_mode_from_file().unwrap(), AuthMode::Enforced);

        // Typo must error rather than silently failing open to Permissive.
        std::fs::write(paths.global_config_file(), "auth_mode = \"enforce\"\n").unwrap();
        assert!(paths.auth_mode_from_file().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforced_isolates_private_sibling_graphs_and_blocks_peer_writes() {
        let store = StoreIdentity::new("alpha", "alice").with_genesis(Some("aaaa1111"));
        let owner_record = Owner {
            owner: "https://subtexture.org/alpha/hostowner/soul/Soul/hostowner".into(),
            genesis: "00009999".into(),
            since: 1,
        };
        let alice = sample_caller("alpha", "alice", "aaaa1111", None, None);
        let bob_squadmate = sample_caller("alpha", "bob", "bbbb2222", None, None);
        let mallory_outsider = sample_caller("beta", "mallory", "mmmm3333", None, None);
        let host_owner = sample_caller("alpha", "hostowner", "00009999", None, None);
        let read_only_ui = sample_caller(
            "alpha",
            "hostowner",
            "00009999",
            Some("viewer"),
            Some(&["pan:read"]),
        );

        let graphs = vec![
            GraphDescriptor {
                graph: "https://subtexture.org/alpha/alice/pan/NamedGraph/private".into(),
                kind: Some("private-notes".into()),
                owner: None,
                visibility: Visibility::Private,
                readable_by: vec![],
            },
            GraphDescriptor {
                graph: "https://subtexture.org/alpha/alice/pan/NamedGraph/shared".into(),
                kind: Some("squad-gallery".into()),
                owner: None,
                visibility: Visibility::Shared,
                readable_by: vec!["https://subtexture.org/alpha".into()],
            },
        ];

        // Anonymous caller: allowed in Permissive, 401 in Enforced.
        assert!(check_store_read(
            AuthMode::Permissive,
            None,
            &store,
            &graphs,
            "pan:read",
            Some(&owner_record)
        )
        .is_ok());
        assert_eq!(
            check_store_read(
                AuthMode::Enforced,
                None,
                &store,
                &graphs,
                "pan:read",
                Some(&owner_record)
            )
            .unwrap_err()
            .http_status(),
            401
        );

        // Outsider mallory: 403 in Enforced.
        assert_eq!(
            check_store_read(
                AuthMode::Enforced,
                Some(&mallory_outsider),
                &store,
                &graphs,
                "pan:read",
                Some(&owner_record)
            )
            .unwrap_err()
            .http_status(),
            403
        );

        // Squadmate bob: may read ONLY the shared graph, NEVER the private sibling graph!
        let bob_graphs = permitted_graphs(
            AuthMode::Enforced,
            Some(&bob_squadmate),
            &store,
            &graphs,
            "pan:read",
            Some(&owner_record),
        )
        .unwrap();
        assert_eq!(bob_graphs.len(), 1);
        assert!(bob_graphs[0].graph.ends_with("/shared"));

        // Squadmate bob CANNOT write to alice's store in either mode.
        assert_eq!(
            check_store_write(
                AuthMode::Enforced,
                Some(&bob_squadmate),
                &store,
                "pan:write",
                Some(&owner_record)
            )
            .unwrap_err()
            .http_status(),
            403
        );
        assert_eq!(
            check_store_write(
                AuthMode::Permissive,
                Some(&bob_squadmate),
                &store,
                "pan:write",
                Some(&owner_record)
            )
            .unwrap_err()
            .http_status(),
            403
        );

        // Alice and Machine Owner see both graphs and can write; read-only service gets 403 on write.
        assert_eq!(
            permitted_graphs(
                AuthMode::Enforced,
                Some(&alice),
                &store,
                &graphs,
                "pan:read",
                Some(&owner_record)
            )
            .unwrap()
            .len(),
            2
        );
        assert!(check_store_write(
            AuthMode::Enforced,
            Some(&host_owner),
            &store,
            "pan:write",
            Some(&owner_record)
        )
        .is_ok());
        assert_eq!(
            check_store_write(
                AuthMode::Enforced,
                Some(&read_only_ui),
                &store,
                "pan:write",
                Some(&owner_record)
            )
            .unwrap_err()
            .http_status(),
            403
        );

        // Service token cannot call machine-owner admin routes even when signed by Owner.
        assert_eq!(
            check_machine_owner(AuthMode::Enforced, Some(&read_only_ui), Some(&owner_record))
                .unwrap_err()
                .http_status(),
            403
        );
        assert!(
            check_machine_owner(AuthMode::Enforced, Some(&host_owner), Some(&owner_record)).is_ok()
        );
    }
}
