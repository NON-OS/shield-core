// NOX Shield wallet core.
// Copyright (C) 2026 NONOS Contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How a send leaves the wallet. Every NOX and ETH send is private by default: a shielded
//! transfer through the v3 pool, whose chain record shows neither sender, recipient nor
//! amount. A public send is an explicit choice, and the screen says so in the words here.

/// The route of a send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum SendRoute {
    /// A shielded transfer: the default.
    #[default]
    Private,
    /// An ordinary transfer from the public account, visible to everyone.
    Public,
}

/// The label the screen shows beside a send's amount.
pub fn label(route: SendRoute) -> &'static str {
    match route {
        SendRoute::Private => "Private: the chain does not show who paid whom or how much",
        SendRoute::Public => "Public: everyone can see this account, the recipient and the amount",
    }
}

/// The route a new send starts on.
#[uniffi::export]
pub fn default_send_route() -> SendRoute {
    SendRoute::default()
}

/// The label for `route`, in the words every screen uses.
#[uniffi::export]
pub fn send_route_label(route: SendRoute) -> String {
    label(route).to_owned()
}
