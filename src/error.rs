// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fmt;

/// Why a sandboxed run could not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The platform or the current backend cannot enforce what was asked.
    Unsupported(String),
    /// The policy or the command is not valid (missing path, bad profile...).
    InvalidPolicy(String),
    /// Setting up the sandbox failed (ACL update, token creation...).
    Setup(String),
    /// The command could not be started.
    Spawn(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported(msg) => write!(f, "not supported: {msg}"),
            Error::InvalidPolicy(msg) => write!(f, "{msg}"),
            Error::Setup(msg) => write!(f, "sandbox setup failed: {msg}"),
            Error::Spawn(msg) => write!(f, "could not start the command: {msg}"),
        }
    }
}

impl std::error::Error for Error {}
