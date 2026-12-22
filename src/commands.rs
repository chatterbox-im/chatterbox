// src/commands.rs
//! Typed UI→App command channel.
//! Replaces the 17-sentinel `(String, String)` RPC that travelled over the chat channel.

use chatterbox::omemo::storage::TrustLevel;

use crate::credentials::Theme;

/// Every action the UI can request of the application layer.
/// Produced by `ChatUI::handle_terminal_event`; consumed by `handle_user_command`.
/// An exhaustive `match` in the consumer means adding a new action requires
/// updating both producer and consumer — the compiler enforces it.
#[derive(Debug)]
pub enum UiCommand {
    /// Exit the event loop after quit confirmation or Ctrl+C.
    Quit,
    /// User pressed Enter with text in the input box (OMEMO-encrypted path).
    /// `id` is the local echo's ID and is used as the wire/origin ID.
    SendMessage { id: String, to: String, body: String },
    /// User typed `/plain <body>` — send without encryption.
    SendPlainMessage { id: String, to: String, body: String },
    /// User accepted a key-verification prompt.
    KeyAccepted { contact: String },
    /// User rejected a key-verification prompt.
    KeyRejected { contact: String },
    /// User toggled a per-device trust flag in the fingerprints dialog.
    SetDeviceTrust { jid: String, device_id: u32, level: TrustLevel },
    /// User pressed Ctrl-F — show the device-fingerprints dialog.
    ShowDeviceFingerprints,
    /// User pressed Ctrl-A — show the add-contact dialog.
    ShowAddContact,
    /// User confirmed adding a contact in the dialog.
    AddContact { jid: String },
    /// User pressed Ctrl-D — start contact removal (shows confirmation).
    RemoveContact { contact: String },
    /// User confirmed contact removal.
    RemoveContactConfirmed { contact: String },
    /// User navigated to a different contact in the sidebar.
    ContactChanged { contact: String },
    /// User reached the top of a conversation and requested older history.
    LoadOlderHistory { contact: String },
    /// User pressed Ctrl-N — toggle OS notifications.
    ToggleOsNotifications,
    /// User pressed Ctrl-L — show or hide system messages.
    ToggleSystemMessages,
    /// User confirmed a theme in the picker; apply and persist the choice.
    SetTheme { theme: Theme },
    /// User pressed Ctrl-P — turn XEP-0280 message carbons on or off.
    ToggleCarbons,
    /// Re-fetch OMEMO device list for the active contact.
    RefetchOmemo { contact: String },
}
