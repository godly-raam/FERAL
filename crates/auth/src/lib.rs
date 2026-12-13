#![forbid(unsafe_code)]

pub mod auth;
pub mod error;
pub mod extract;
pub mod http;
pub mod session_import;

pub use auth::{AuthContext, RequestTemplate, Role, ANON, REQUEST_TIMEOUT};
pub use error::AuthError;
pub use extract::Extractor;
pub use http::{client, missing_identifier, with_last_identifier, Probe};
pub use session_import::{
    load_role_session, parse_header_block, parse_netscape_cookies, parse_playwright_state,
    ImportedSession,
};
