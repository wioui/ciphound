//! This machine: what its tools offer, what its services answer, and its packages.

use crate::errors::Result;
use crate::model::Found;
use crate::net::Network;

/// Ask the tools and the services of this machine. Nothing leaves it.
pub fn look(_network: &Network) -> Result<Found> {
    Ok(Found {
        title: "This machine".to_owned(),
        ..Found::default()
    })
}
