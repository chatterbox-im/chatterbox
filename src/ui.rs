use anyhow::Result;
use crossterm::{
    event::{self, DisableFocusChange, EnableFocusChange, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use log::debug; // Add the debug import
use log::info; // Add the log import
use ratatui::{
    prelude::*,
    widgets::{
        Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState,
        Wrap,
    },
    Frame,
};
use std::{
    cell::Cell as StdCell,
    collections::{HashMap, HashSet},
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
use textwrap::{wrap, Options, WordSplitter};
use tui_input::{backend::crossterm::EventHandler, Input};
use uuid::Uuid;

use crate::credentials::Theme;

// Use the new Message type from the models module and TypingStatus from xmpp
use chatterbox::models::{ContactStatus, DeliveryStatus, Message};
use chatterbox::omemo::TrustLevel;
use chatterbox::xmpp::chat_states::TypingStatus;

// Export types needed by main module
pub use ratatui::backend::CrosstermBackend;
pub use ratatui::Terminal;

const EVENT_READER_POLL_TIMEOUT: Duration = Duration::from_millis(250);

pub struct TerminalEventReader {
    rx: tokio::sync::mpsc::UnboundedReceiver<Event>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl TerminalEventReader {
    pub fn new() -> Self {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);

        let thread = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match event::poll(EVENT_READER_POLL_TIMEOUT) {
                    Ok(true) => match event::read() {
                        Ok(event) => {
                            if tx.send(event).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            debug!("Terminal event read failed: {}", e);
                            break;
                        }
                    },
                    Ok(false) => {}
                    Err(e) => {
                        debug!("Terminal event poll failed: {}", e);
                        break;
                    }
                }
            }
        });

        Self {
            rx,
            stop,
            thread: Some(thread),
        }
    }

    pub async fn recv(&mut self) -> Option<Event> {
        self.rx.recv().await
    }
}

impl Drop for TerminalEventReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct ChatUI {
    pub messages: Vec<Message>, // Make messages public so it can be accessed from main.rs
    input: Input,
    contact: String,
    pub contacts: Vec<String>,
    active_tab: Tab,
    current_contact_index: usize,
    contact_status: HashMap<String, ContactStatus>,
    typing_states: HashMap<String, (TypingStatus, chrono::DateTime<chrono::Utc>)>, // Contact -> (Status, Timestamp)
    omemo_enabled: bool, // Track if OMEMO encryption is enabled
    os_notifications_enabled: bool,
    carbons_enabled: bool,
    terminal_focused: bool,
    quit_confirmation: bool,
    theme: Theme,
    theme_picker: Option<ThemePicker>,
    key_confirmation: Option<KeyConfirmation>, // Add this field for key confirmation popup
    contact_add_dialog: Option<ContactAddDialog>, // Add this field for adding new contacts
    contact_remove_dialog: Option<ContactRemoveDialog>, // Add this field for remove confirmation
    help_dialog: Option<HelpDialog>,           // Add this field for help popup
    device_fingerprints_dialog: Option<DeviceFingerprintsDialog>, // Add this field for device fingerprints popup
    friend_request_notification: Option<FriendRequestNotification>, // Add this field for friend request notifications
    toasts: Vec<Toast>,
    resources: HashMap<String, Vec<String>>, // Map of base JID -> resource JIDs
    connection_status: bool,                 // Track XMPP server connection status
    sidebar_hidden: bool,                    // Whether the contacts sidebar is hidden
    system_messages_hidden: bool,
    message_scroll_offset: StdCell<Option<usize>>, // None = auto-scroll to bottom, Some(n) = n lines scrolled up from bottom
    max_message_scroll: StdCell<usize>,
    keep_scroll_at_top: StdCell<bool>,
    selected_message_id: Option<String>,
    replying_to: Option<ReplyTarget>,
    older_history_loading: bool,
    history_loading_frame: StdCell<usize>,
    has_older_history: bool,
    unread_contacts: HashSet<String>,     // Contacts with unread messages
    pub history_loaded_contacts: HashSet<String>, // Contacts whose history has been loaded
}

// Add this new struct to represent key confirmation data
struct KeyConfirmation {
    contact: String,
    fingerprint: String,
    device_id: Option<String>,
}

// Add this new struct for the add contact dialog
struct ContactAddDialog {
    input: Input,
    server_domain: String, // Store the current server's domain for username-only JIDs
}

// Add this new struct for contact removal confirmation
struct ContactRemoveDialog {
    contact: String, // The contact to be removed
}

// Add this new struct for help dialog
struct HelpDialog {
    scroll: usize,
    // Set while drawing, since how much can scroll depends on the terminal height.
    max_scroll: StdCell<usize>,
}

struct ThemePicker {
    original_theme: Theme,
    selected: usize,
}

// Device fingerprints / trust table dialog (opened with Ctrl+F)
struct DeviceFingerprintsDialog {
    /// Contact devices: (device_id, fingerprint, trust).
    contact_rows: Vec<(String, String, TrustLevel)>,
    contact_jid: Option<String>,
    /// Own devices: (device_id, fingerprint, trust, is_current_device).
    own_rows: Vec<(String, String, TrustLevel, bool)>,
    /// Bare JID of the local account (used when toggling own-device trust).
    own_jid: String,
    /// Unified cursor: 0..contact_rows.len() = contact section,
    /// contact_rows.len()..total = own section.
    selected_row: usize,
}

// Add this new struct for friend request notification
struct FriendRequestNotification {
    contact: String, // The contact that was automatically accepted
    timestamp: chrono::DateTime<chrono::Utc>, // When the notification was created (for auto-dismiss)
}

struct Toast {
    message: String,
    timestamp: chrono::DateTime<chrono::Utc>,
}

struct ReplyTarget {
    sender: String,
    content: String,
}

enum Tab {
    Messages,
    Contacts,
}

impl Theme {
    const ALL: [Self; 3] = [Self::Dark, Self::Light, Self::Sepia];

    fn name(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::Sepia => "Sepia",
        }
    }

    fn base_style(self) -> Style {
        match self {
            // Preserve the existing terminal defaults and accent colors.
            Self::Dark => Style::default(),
            Self::Light => Style::default().fg(Color::Black).bg(Color::White),
            // Closest 256-color match to Solarized Light's cream (#fdf6e3).
            // Indexed colors also work in terminals without true-color support.
            Self::Sepia => Style::default().fg(Color::Black).bg(Color::Indexed(230)),
        }
    }

    fn foreground(self, dark_color: Color) -> Style {
        match self {
            Self::Dark => Style::default().fg(dark_color),
            Self::Light | Self::Sepia => self.base_style(),
        }
    }

    fn focused_border_style(self) -> Style {
        match self {
            Self::Dark => self.foreground(Color::Yellow),
            Self::Light | Self::Sepia => self.base_style().add_modifier(Modifier::BOLD),
        }
    }

    fn selection_style(self, dark_background: Color) -> Style {
        match self {
            Self::Dark => Style::default()
                .bg(dark_background)
                .add_modifier(Modifier::BOLD),
            Self::Light | Self::Sepia => self
                .base_style()
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        }
    }
}

impl ChatUI {
    pub fn new() -> Self {
        ChatUI {
            messages: Vec::new(),
            input: Input::default(),
            contact: String::new(),
            contacts: Vec::new(),
            active_tab: Tab::Messages,
            current_contact_index: 0,
            contact_status: HashMap::new(),
            typing_states: HashMap::new(),
            omemo_enabled: true, // Default to enabled
            os_notifications_enabled: false,
            carbons_enabled: false,
            terminal_focused: true,
            quit_confirmation: false,
            theme: Theme::default(),
            theme_picker: None,
            key_confirmation: None,                  // Initialize to None
            contact_add_dialog: None,                // Initialize to None
            contact_remove_dialog: None,             // Initialize to None
            help_dialog: None,                       // Initialize to None
            device_fingerprints_dialog: None,        // Initialize to None
            friend_request_notification: None,       // Initialize to None
            toasts: Vec::new(),
            resources: HashMap::new(),               // Initialize resources map
            connection_status: false,                // Initialize connection status to disconnected
            sidebar_hidden: false,                   // Sidebar visible by default
            system_messages_hidden: false,
            message_scroll_offset: StdCell::new(None), // Auto-scroll to bottom by default
            max_message_scroll: StdCell::new(0),
            keep_scroll_at_top: StdCell::new(false),
            selected_message_id: None,
            replying_to: None,
            older_history_loading: false,
            history_loading_frame: StdCell::new(0),
            has_older_history: true,
            unread_contacts: HashSet::new(),         // No unread messages initially
            history_loaded_contacts: HashSet::new(), // No history loaded yet
        }
    }

    // Helper method to extract the base JID (without resource) from a full JID
    fn get_base_jid(jid: &str) -> String {
        jid.split('/').next().unwrap_or(jid).to_string()
    }

    // Helper method to get any resource part from a JID
    fn get_resource(jid: &str) -> Option<String> {
        let parts: Vec<&str> = jid.splitn(2, '/').collect();
        if parts.len() > 1 && !parts[1].is_empty() {
            Some(parts[1].to_string())
        } else {
            None
        }
    }

    pub fn add_message(&mut self, message: Message) {
        // Mark contact as unread if message is from someone other than the active contact
        let sender_base = Self::get_base_jid(&message.sender_id);
        if sender_base != "me" && sender_base != "system" && sender_base != self.contact {
            self.unread_contacts.insert(sender_base);
        }

        // First check if we already have this message by ID
        if let Some(idx) = self.messages.iter().position(|m| m.id == message.id) {
            // Update the existing message's status
            let existing = &mut self.messages[idx];
            // A pending local echo is confirmed by the copy from the send path,
            // which knows whether the message actually went out encrypted.
            if existing.delivery_status == DeliveryStatus::Sending
                && matches!(existing.direction, chatterbox::models::Direction::Outgoing { .. })
            {
                existing.encrypted = message.encrypted;
            }
            existing.delivery_status = message.delivery_status;
            // Only update timestamp if the new timestamp is more recent
            if message.timestamp > existing.timestamp {
                existing.timestamp = message.timestamp;
            }
        } else {
            // Content-based fallback: if same sender/recipient/content and timestamps are
            // within 60 seconds of each other, treat as the same message (handles duplicate
            // SQLite rows that have different IDs, e.g. from wire-id vs carbon-UUID mismatch).
            let delta_ms: i64 = 60_000;
            if let Some(idx) = self.messages.iter().position(|m| {
                m.sender_id == message.sender_id
                    && m.recipient_id == message.recipient_id
                    && m.content == message.content
                    && !m.content.is_empty()
                    && (m.timestamp.0 - message.timestamp.0).abs() < delta_ms
            }) {
                // It's likely the same message with a different ID, update status
                let existing = &mut self.messages[idx];
                // Only update if the new status is "higher" in the delivery chain
                if message.delivery_status as u8 > existing.delivery_status as u8 {
                    existing.delivery_status = message.delivery_status;
                }
                if message.timestamp > existing.timestamp {
                    existing.timestamp = message.timestamp;
                }
            } else {
                // Insert in chronological order by timestamp
                let insert_pos = self
                    .messages
                    .partition_point(|m| m.timestamp <= message.timestamp);
                self.messages.insert(insert_pos, message);
            }
        }
    }

    /// Apply a delivery status change to an existing message, leaving its
    /// timestamp and encryption flag untouched. Returns `false` (and adds
    /// nothing) when no message has that ID.
    pub fn update_delivery_status(&mut self, id: &str, status: DeliveryStatus) -> bool {
        match self.messages.iter_mut().find(|m| m.id == id) {
            Some(message) => {
                message.delivery_status = status;
                true
            }
            None => false,
        }
    }

    pub fn add_contact(&mut self, contact: &str) {
        let base_jid = Self::get_base_jid(contact);
        let resource = Self::get_resource(contact);

        // Store the resource if present
        if let Some(res) = resource {
            let resources = self
                .resources
                .entry(base_jid.clone())
                .or_insert_with(Vec::new);
            if !resources.contains(&res) {
                resources.push(res);
            }
        }

        // Only add the base JID to contacts list if not already present
        if !self.contacts.contains(&base_jid) {
            self.contacts.push(base_jid);
        }
    }

    // Get all resources for a given base JID
    pub fn get_resources(&self, base_jid: &str) -> Vec<String> {
        self.resources.get(base_jid).cloned().unwrap_or_default()
    }

    pub fn set_active_contact(&mut self, contact: &str) {
        let contact = Self::get_base_jid(contact);
        if self.contact != contact {
            self.selected_message_id = None;
            self.replying_to = None;
        }
        self.contact = contact;
        // Keep the sidebar highlight in sync with the active contact.
        if let Some(idx) = self.contacts.iter().position(|c| c == &self.contact) {
            self.current_contact_index = idx;
        }
    }

    pub fn has_active_contact(&self) -> bool {
        !self.contact.is_empty()
    }

    // Add this method to show key confirmation popup
    /// Shows a popup dialog asking the user to confirm or reject an unrecognized OMEMO key
    ///
    /// # Arguments
    /// * `contact` - The contact whose key needs confirmation
    /// * `fingerprint` - The fingerprint of the key (should be formatted for display)
    /// * `device_id` - Optional device ID associated with the key
    pub fn show_key_confirmation(
        &mut self,
        contact: &str,
        fingerprint: &str,
        device_id: Option<&str>,
    ) {
        //debug!{"UI: Showing key confirmation for contact: {} with fingerprint {} for device {}", contact, fingerprint, device_id.unwrap_or("N/A")};
        self.key_confirmation = Some(KeyConfirmation {
            contact: contact.to_string(),
            fingerprint: fingerprint.to_string(),
            device_id: device_id.map(|id| id.to_string()),
        });
    }

    // Add this method to show add contact dialog
    /// Shows a popup dialog for adding a new contact
    ///
    /// # Arguments
    /// * `server_domain` - The current server's domain for username-only JIDs
    pub fn show_add_contact_dialog(&mut self, server_domain: &str) {
        self.contact_add_dialog = Some(ContactAddDialog {
            input: Input::default(),
            server_domain: server_domain.to_string(),
        });
    }

    /// Shows a popup dialog asking the user to confirm contact removal
    ///
    /// # Arguments
    /// * `contact` - The contact to be removed
    pub fn show_contact_remove_dialog(&mut self, contact: &str) {
        self.contact_remove_dialog = Some(ContactRemoveDialog {
            contact: contact.to_string(),
        });
    }

    /// Shows a help dialog with all available shortcuts
    pub fn show_help_dialog(&mut self) {
        self.help_dialog = Some(HelpDialog {
            scroll: 0,
            max_scroll: StdCell::new(0),
        });
    }

    /// Shows the OMEMO device-trust table dialog (Ctrl+F).
    pub fn show_device_fingerprints_dialog(
        &mut self,
        own_jid: String,
        own_rows: Vec<(String, String, TrustLevel, bool)>,
        contact_jid: Option<String>,
        contact_rows: Vec<(String, String, TrustLevel)>,
    ) {
        self.device_fingerprints_dialog = Some(DeviceFingerprintsDialog {
            own_jid,
            own_rows,
            contact_jid,
            contact_rows,
            selected_row: 0,
        });
    }

    /// Shows a non-blocking notification when a friend request is automatically accepted
    ///
    /// # Arguments
    /// * `contact` - The contact whose request was automatically accepted
    pub fn show_friend_request_notification(&mut self, contact: &str) {
        debug!(
            "UI: Showing friend request notification for contact: {}",
            contact
        );
        self.friend_request_notification = Some(FriendRequestNotification {
            contact: contact.to_string(),
            timestamp: chrono::Utc::now(),
        });

        // Add a system message about the friend request acceptance
        self.add_message(Message::system(
            "me",
            format!("Friend request from {} automatically accepted", contact),
        ));
    }

    // Add a helper method to process the entered JID
    fn process_jid_input(&self, input: &str) -> String {
        let input = input.trim();

        // If the input already contains @, assume it's a full JID
        if input.contains('@') {
            return input.to_string();
        }

        // Otherwise, append the server domain from the dialog
        if let Some(dialog) = &self.contact_add_dialog {
            // Add the server domain to create a proper JID
            format!("{}@{}", input, dialog.server_domain)
        } else {
            // This is a fallback but shouldn't happen as the dialog should always be present
            // when this method is called during contact addition
            log::warn!("Processing JID input without active dialog: {}", input);
            input.to_string()
        }
    }

    pub fn handle_terminal_event(
        &mut self,
        terminal_event: Event,
    ) -> Result<Option<crate::commands::UiCommand>> {
        if let Some(focused) = focus_state_from_event(&terminal_event) {
            self.terminal_focused = focused;
            return Ok(None);
        }

        let Event::Key(key) = terminal_event else {
            return Ok(None);
        };

        if key.kind != KeyEventKind::Press {
            return Ok(None);
        }

        // Ctrl+C quits immediately, even when a confirmation or other dialog is open.
        if key.code == KeyCode::Char('c') && key.modifiers.contains(event::KeyModifiers::CONTROL) {
            return Ok(Some(crate::commands::UiCommand::Quit));
        }

        if self.quit_confirmation {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.quit_confirmation = false;
                    return Ok(Some(crate::commands::UiCommand::Quit));
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.quit_confirmation = false;
                }
                _ => {}
            }
            return Ok(None);
        }

        if let Some(dialog) = &mut self.theme_picker {
            match key.code {
                KeyCode::Up => {
                    dialog.selected = dialog.selected.saturating_sub(1);
                    self.theme = Theme::ALL[dialog.selected];
                }
                KeyCode::Down => {
                    dialog.selected = (dialog.selected + 1).min(Theme::ALL.len() - 1);
                    self.theme = Theme::ALL[dialog.selected];
                }
                KeyCode::Enter => {
                    self.theme_picker = None;
                    return Ok(Some(crate::commands::UiCommand::SetTheme {
                        theme: self.theme,
                    }));
                }
                KeyCode::Esc => {
                    self.theme = dialog.original_theme;
                    self.theme_picker = None;
                }
                _ => {}
            }
            return Ok(None);
        }

        // Handle key confirmation popup if active
        if self.key_confirmation.is_some() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    // Accept the key
                    let contact = self.key_confirmation.as_ref().unwrap().contact.clone();
                    self.key_confirmation = None;

                    // Add system message about key acceptance
                    self.add_message(Message::system(
                        "me",
                        format!("OMEMO key for {} has been accepted", contact),
                    ));

                    return Ok(Some(crate::commands::UiCommand::KeyAccepted { contact }));
                }
                KeyCode::Char('n') | KeyCode::Char('N') => {
                    // Reject the key
                    let contact = self.key_confirmation.as_ref().unwrap().contact.clone();
                    self.key_confirmation = None;

                    // Add system message about key rejection
                    self.add_message(Message::system(
                        "me",
                        format!("OMEMO key for {} has been rejected", contact),
                    ));

                    return Ok(Some(crate::commands::UiCommand::KeyRejected { contact }));
                }
                _ => {} // Ignore other keys when popup is active
            }
            return Ok(None);
        }

        // Handle contact remove confirmation dialog if active
        if let Some(dialog) = &self.contact_remove_dialog {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    // Confirm contact removal
                    let contact = dialog.contact.clone();
                    self.contact_remove_dialog = None;

                    // Add system message about the removal
                    self.add_message(Message::system(
                        "me",
                        format!("Removing contact {}...", contact),
                    ));

                    return Ok(Some(crate::commands::UiCommand::RemoveContactConfirmed { contact }));
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    // Cancel contact removal
                    self.contact_remove_dialog = None;

                    // Add system message about cancellation
                    self.add_message(Message::system(self.contact.clone(), "Contact removal cancelled"));

                    return Ok(None);
                }
                _ => {} // Ignore other keys when dialog is active
            }
            return Ok(None);
        }

        // Handle contact add dialog if active
        if let Some(dialog) = &self.contact_add_dialog {
            match key.code {
                KeyCode::Esc => {
                    // Cancel the dialog
                    self.contact_add_dialog = None;
                    return Ok(None);
                }
                KeyCode::Enter => {
                    // Process and add contact
                    let input = dialog.input.value().trim();
                    if !input.is_empty() {
                        let contact_jid = self.process_jid_input(input);
                        self.contact_add_dialog = None;

                        // Return the new contact JID to be added
                        return Ok(Some(crate::commands::UiCommand::AddContact { jid: contact_jid }));
                    }
                }
                _ => {
                    // Create a new dialog with the updated input
                    let mut new_input = dialog.input.clone();
                    new_input.handle_event(&Event::Key(key));

                    // Update the dialog with the modified input
                    self.contact_add_dialog = Some(ContactAddDialog {
                        input: new_input,
                        server_domain: dialog.server_domain.clone(),
                    });
                }
            }
            return Ok(None);
        }

        // Handle help dialog if active
        if let Some(dialog) = &mut self.help_dialog {
            let max_scroll = dialog.max_scroll.get();
            match key.code {
                // Arrow keys scroll when the dialog doesn't fit the terminal.
                KeyCode::Up if max_scroll > 0 => dialog.scroll = dialog.scroll.saturating_sub(1),
                KeyCode::Down if max_scroll > 0 => {
                    dialog.scroll = (dialog.scroll + 1).min(max_scroll)
                }
                KeyCode::PageUp if max_scroll > 0 => {
                    dialog.scroll = dialog.scroll.saturating_sub(10)
                }
                KeyCode::PageDown if max_scroll > 0 => {
                    dialog.scroll = (dialog.scroll + 10).min(max_scroll)
                }
                // Any other key press will close the help dialog
                _ => self.help_dialog = None,
            }
            return Ok(None);
        }

        // Handle device fingerprints / trust dialog if active
        if let Some(ref mut dialog) = self.device_fingerprints_dialog {
            let n_contact = dialog.contact_rows.len();
            let n_own = dialog.own_rows.len();
            let total = n_contact + n_own;
            match key.code {
                KeyCode::Up => {
                    if total > 0 && dialog.selected_row > 0 {
                        dialog.selected_row -= 1;
                    }
                }
                KeyCode::Down => {
                    if total > 0 && dialog.selected_row + 1 < total {
                        dialog.selected_row += 1;
                    }
                }
                KeyCode::Char(' ') | KeyCode::Enter => {
                    let sel = dialog.selected_row;
                    if sel < n_contact {
                        // Contact device row
                        let row = &mut dialog.contact_rows[sel];
                        let jid = dialog.contact_jid.clone().unwrap_or_default();
                        let device_id = row.0.clone();
                        let new_level = if matches!(row.2, TrustLevel::Trusted | TrustLevel::Verified) {
                            TrustLevel::Untrusted
                        } else {
                            TrustLevel::Trusted
                        };
                        row.2 = new_level.clone();
                        if let Ok(did) = device_id.parse::<u32>() {
                            return Ok(Some(crate::commands::UiCommand::SetDeviceTrust {
                                jid,
                                device_id: did,
                                level: new_level,
                            }));
                        }
                    } else {
                        // Own device row — skip "this device"
                        let own_idx = sel - n_contact;
                        if let Some(row) = dialog.own_rows.get_mut(own_idx) {
                            let is_current = row.3;
                            if !is_current {
                                let jid = dialog.own_jid.clone();
                                let device_id = row.0.clone();
                                let new_level = if matches!(row.2, TrustLevel::Trusted | TrustLevel::Verified) {
                                    TrustLevel::Untrusted
                                } else {
                                    TrustLevel::Trusted
                                };
                                row.2 = new_level.clone();
                                if let Ok(did) = device_id.parse::<u32>() {
                                    return Ok(Some(crate::commands::UiCommand::SetDeviceTrust {
                                        jid,
                                        device_id: did,
                                        level: new_level,
                                    }));
                                }
                            }
                        }
                    }
                }
                KeyCode::Esc => {
                    self.device_fingerprints_dialog = None;
                }
                _ => {} // absorb other keys — don't close dialog accidentally
            }
            return Ok(None);
        }

        match key.code {
            KeyCode::Esc => {
                if self.selected_message_id.take().is_some() {
                    return Ok(None);
                }
                if self.replying_to.take().is_some() {
                    return Ok(None);
                }
                self.quit_confirmation = true;
                return Ok(None);
            }
            KeyCode::Enter => {
                if self.begin_reply_to_selected_message() {
                    return Ok(None);
                }

                if !self.input.value().is_empty() {
                    // Message factories require a real JID; the active contact can
                    // be empty (nothing selected yet) or an "[Error: ...]" entry.
                    if chatterbox::jid::BareJid::parse(&self.contact).is_err() {
                        self.show_toast("Select a contact before sending a message.");
                        return Ok(None);
                    }

                    let raw_input = self.input.value().to_string();
                    let (send_plaintext, response_content) =
                        if let Some(plain_body) = raw_input.strip_prefix("/plain ") {
                            (true, plain_body)
                        } else {
                            (false, raw_input.as_str())
                        };
                    let message_content = if let Some(reply) = self.replying_to.take() {
                        quoted_reply_body(&reply.content, response_content)
                    } else {
                        response_content.to_string()
                    };
                    let recipient_jid = self.contact.clone();

                    // Clear input field immediately
                    self.input = Input::default();

                    // Local echo. Its ID is reused as the wire ID so the send
                    // confirmation and delivery receipt update this same entry.
                    let msg_id = Uuid::new_v4().to_string();
                    let mut message = if self.omemo_enabled && !send_plaintext {
                        Message::outgoing_encrypted(
                            msg_id.clone(),
                            recipient_jid.clone(),
                            message_content.clone(),
                        )
                    } else {
                        Message::outgoing_plaintext(
                            msg_id.clone(),
                            recipient_jid.clone(),
                            message_content.clone(),
                        )
                    };
                    message.delivery_status = DeliveryStatus::Sending;

                    // Add the message to UI immediately
                    self.add_message(message);

                    // /plain prefix bypasses OMEMO
                    if send_plaintext {
                        return Ok(Some(crate::commands::UiCommand::SendPlainMessage {
                            id: msg_id,
                            to: recipient_jid,
                            body: message_content,
                        }));
                    }

                    return Ok(Some(crate::commands::UiCommand::SendMessage {
                        id: msg_id,
                        to: recipient_jid,
                        body: message_content,
                    }));
                }
            }
            KeyCode::Tab => {
                self.selected_message_id = None;
                self.active_tab = match self.active_tab {
                    Tab::Messages => Tab::Contacts,
                    Tab::Contacts => Tab::Messages,
                };
            }
            KeyCode::Char('o') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                // Toggle OMEMO encryption
                self.omemo_enabled = !self.omemo_enabled;

                // Add a system message about the change
                let status_msg = if self.omemo_enabled {
                    "OMEMO encryption enabled for this conversation"
                } else {
                    "OMEMO encryption disabled for this conversation"
                };

                self.add_message(Message::system("me", status_msg));
            }
            KeyCode::Char('n') | KeyCode::Char('N')
                if key.modifiers.contains(event::KeyModifiers::CONTROL)
                    && !key.modifiers.contains(event::KeyModifiers::SHIFT) =>
            {
                self.os_notifications_enabled = !self.os_notifications_enabled;
                let status_msg = if self.os_notifications_enabled {
                    "OS notifications enabled"
                } else {
                    "OS notifications disabled"
                };

                self.add_message(Message::system("me", status_msg));
                return Ok(Some(crate::commands::UiCommand::ToggleOsNotifications));
            }
            KeyCode::Char('t') | KeyCode::Char('T')
                if key.modifiers.contains(event::KeyModifiers::CONTROL) =>
            {
                self.theme_picker = Some(ThemePicker {
                    original_theme: self.theme,
                    selected: Theme::ALL
                        .iter()
                        .position(|theme| *theme == self.theme)
                        .unwrap_or(0),
                });
            }
            KeyCode::Char('a') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                // Show add contact dialog
                // We'll use the base domain from the current credentials
                // The server domain will be supplied by main.rs before showing the dialog
                return Ok(Some(crate::commands::UiCommand::ShowAddContact));
            }
            KeyCode::Char('d') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                // Delete/remove the current contact
                if self.has_active_contact() {
                    let current_contact = self.contact.clone();

                    // Request contact removal from the main app
                    return Ok(Some(crate::commands::UiCommand::RemoveContact { contact: current_contact }));
                }
            }
            KeyCode::Char('h') | KeyCode::Char('H')
                if key.modifiers.contains(event::KeyModifiers::CONTROL) =>
            {
                // Show help dialog
                self.show_help_dialog();
                return Ok(None);
            }
            KeyCode::Char('f') | KeyCode::Char('F')
                if key.modifiers.contains(event::KeyModifiers::CONTROL) =>
            {
                return Ok(Some(crate::commands::UiCommand::ShowDeviceFingerprints));
            }
            KeyCode::Char('p') | KeyCode::Char('P')
                if key.modifiers.contains(event::KeyModifiers::CONTROL) =>
            {
                return Ok(Some(crate::commands::UiCommand::ToggleCarbons));
            }
            KeyCode::Char('r') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                if self.has_active_contact() {
                    return Ok(Some(crate::commands::UiCommand::RefetchOmemo {
                        contact: self.contact.clone(),
                    }));
                }
            }
            KeyCode::Char('s') if key.modifiers.contains(event::KeyModifiers::CONTROL) => {
                self.sidebar_hidden = !self.sidebar_hidden;
            }
            KeyCode::Char('l') | KeyCode::Char('L')
                if key.modifiers.contains(event::KeyModifiers::CONTROL) =>
            {
                self.system_messages_hidden = !self.system_messages_hidden;
                // A system message would be hidden itself, so confirm with a toast.
                self.show_toast(if self.system_messages_hidden {
                    "System messages hidden (Ctrl+L to show)"
                } else {
                    "System messages shown"
                });
                return Ok(Some(crate::commands::UiCommand::ToggleSystemMessages));
            }
            KeyCode::Up => {
                if let Tab::Contacts = self.active_tab {
                    if !self.contacts.is_empty() {
                        self.current_contact_index =
                            (self.current_contact_index + self.contacts.len() - 1)
                                % self.contacts.len();
                        let new_contact = self.contacts[self.current_contact_index].clone();
                        let contact_changed = new_contact != self.contact;
                        self.contact = new_contact;

                        // Clear unread status for the newly selected contact
                        if contact_changed {
                            self.unread_contacts.remove(&self.contact);
                            return Ok(Some(crate::commands::UiCommand::ContactChanged {
                                contact: self.contact.clone(),
                            }));
                        }
                    }
                } else if let Tab::Messages = self.active_tab {
                    self.select_message_for_reply(-1);
                }
            }
            KeyCode::Down => {
                if let Tab::Contacts = self.active_tab {
                    if !self.contacts.is_empty() {
                        self.current_contact_index =
                            (self.current_contact_index + 1) % self.contacts.len();
                        let new_contact = self.contacts[self.current_contact_index].clone();
                        let contact_changed = new_contact != self.contact;
                        self.contact = new_contact;

                        // Clear unread status for the newly selected contact
                        if contact_changed {
                            self.unread_contacts.remove(&self.contact);
                            return Ok(Some(crate::commands::UiCommand::ContactChanged {
                                contact: self.contact.clone(),
                            }));
                        }
                    }
                } else if let Tab::Messages = self.active_tab {
                    self.select_message_for_reply(1);
                }
            }
            KeyCode::PageUp => {
                // Scroll messages up (Fn+Up on Mac)
                if let Tab::Messages = self.active_tab {
                    self.selected_message_id = None;
                    self.scroll_messages_up(10);
                    if let Some(command) = self.request_older_history_if_at_top() {
                        return Ok(Some(command));
                    }
                }
            }
            KeyCode::PageDown => {
                // Scroll messages down (Fn+Down on Mac)
                if let Tab::Messages = self.active_tab {
                    self.selected_message_id = None;
                    self.scroll_messages_down(10);
                }
            }
            KeyCode::End => {
                // Jump back to latest messages
                self.selected_message_id = None;
                self.message_scroll_offset.set(None);
            }
            _ => {
                if let Tab::Messages = self.active_tab {
                    self.selected_message_id = None;
                    // Option+Left/Right for word navigation (macOS style)
                    if key.modifiers.contains(event::KeyModifiers::ALT) {
                        match key.code {
                            KeyCode::Left => {
                                let val = self.input.value();
                                let cursor = self.input.cursor();
                                // Move left past whitespace, then past word chars
                                let bytes = val.as_bytes();
                                let mut pos = cursor;
                                while pos > 0 && bytes[pos - 1] == b' ' {
                                    pos -= 1;
                                }
                                while pos > 0 && bytes[pos - 1] != b' ' {
                                    pos -= 1;
                                }
                                // Move cursor to new position
                                let steps = cursor - pos;
                                for _ in 0..steps {
                                    self.input.handle_event(&Event::Key(
                                        crossterm::event::KeyEvent::new(
                                            KeyCode::Left,
                                            event::KeyModifiers::NONE,
                                        ),
                                    ));
                                }
                            }
                            KeyCode::Right => {
                                let val = self.input.value();
                                let cursor = self.input.cursor();
                                let len = val.len();
                                let bytes = val.as_bytes();
                                // Move right past word chars, then past whitespace
                                let mut pos = cursor;
                                while pos < len && bytes[pos] != b' ' {
                                    pos += 1;
                                }
                                while pos < len && bytes[pos] == b' ' {
                                    pos += 1;
                                }
                                let steps = pos - cursor;
                                for _ in 0..steps {
                                    self.input.handle_event(&Event::Key(
                                        crossterm::event::KeyEvent::new(
                                            KeyCode::Right,
                                            event::KeyModifiers::NONE,
                                        ),
                                    ));
                                }
                            }
                            _ => {
                                self.input.handle_event(&Event::Key(key));
                            }
                        }
                    } else {
                        self.input.handle_event(&Event::Key(key));
                    }
                }
            }
        }
        Ok(None)
    }

    fn message_is_in_active_conversation(&self, message: &Message) -> bool {
        if self.contact.is_empty() {
            return true;
        }

        let sender_base = Self::get_base_jid(&message.sender_id);
        let recipient_base = Self::get_base_jid(&message.recipient_id);
        sender_base == self.contact
            || recipient_base == self.contact
            || (matches!(
                message.direction,
                chatterbox::models::Direction::System { .. }
            ) && (recipient_base == self.contact || recipient_base == "me"))
    }

    fn selectable_message_ids(&self) -> Vec<&str> {
        self.messages
            .iter()
            .filter(|message| {
                self.message_is_in_active_conversation(message)
                    && !matches!(
                        message.direction,
                        chatterbox::models::Direction::System { .. }
                    )
            })
            .map(|message| message.id.as_str())
            .collect()
    }

    fn select_message_for_reply(&mut self, direction: isize) {
        let message_ids = self.selectable_message_ids();
        if message_ids.is_empty() {
            self.selected_message_id = None;
            return;
        }

        let selected_index = self
            .selected_message_id
            .as_deref()
            .and_then(|selected| message_ids.iter().position(|id| *id == selected));
        let next_index = match selected_index {
            None => message_ids.len() - 1,
            Some(index) if direction < 0 => index.saturating_sub(1),
            Some(index) => (index + 1).min(message_ids.len() - 1),
        };
        self.selected_message_id = Some(message_ids[next_index].to_string());
    }

    fn begin_reply_to_selected_message(&mut self) -> bool {
        let Some(selected_id) = self.selected_message_id.take() else {
            return false;
        };
        let Some(message) = self
            .messages
            .iter()
            .find(|message| message.id == selected_id)
        else {
            return false;
        };

        let sender = match &message.direction {
            chatterbox::models::Direction::Outgoing { .. } => "You".to_string(),
            chatterbox::models::Direction::Incoming { from } => from.to_string(),
            chatterbox::models::Direction::System { .. } => return false,
        };
        self.replying_to = Some(ReplyTarget {
            sender,
            content: message.content.clone(),
        });
        true
    }

    fn scroll_messages_up(&mut self, lines: usize) {
        let current = self.message_scroll_offset.get().unwrap_or(0);
        let max_offset = self.max_message_scroll.get();
        if max_offset > 0 {
            self.message_scroll_offset
                .set(Some(current.saturating_add(lines).min(max_offset)));
        }
    }

    fn request_older_history_if_at_top(&mut self) -> Option<crate::commands::UiCommand> {
        let at_top = !self.messages.is_empty()
            && self.message_scroll_offset.get().unwrap_or(0) >= self.max_message_scroll.get();
        if at_top && !self.older_history_loading && self.has_older_history {
            self.older_history_loading = true;
            self.history_loading_frame.set(0);
            return Some(crate::commands::UiCommand::LoadOlderHistory {
                contact: self.contact.clone(),
            });
        }
        None
    }

    fn scroll_messages_down(&mut self, lines: usize) {
        if let Some(offset) = self.message_scroll_offset.get() {
            if offset <= lines {
                self.message_scroll_offset.set(None);
            } else {
                self.message_scroll_offset.set(Some(offset - lines));
            }
        }
    }

    pub fn draw(&self, frame: &mut Frame) {
        let size = frame.area();
        let theme = self.theme;
        frame.render_widget(Block::default().style(theme.base_style()), size);

        // Create a layout with 3 horizontal sections
        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(if self.sidebar_hidden {
                vec![Constraint::Length(0), Constraint::Percentage(100)]
            } else {
                vec![Constraint::Percentage(20), Constraint::Percentage(80)]
            })
            .split(size);

        // Split the right section for messages, input, and help
        let chat_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Min(5),    // Messages area
                Constraint::Length(3), // Input box
                Constraint::Length(1), // Help line
            ])
            .split(chunks[1]);

        // Draw contacts list
        let contacts: Vec<ListItem> = self
            .contacts
            .iter()
            .enumerate()
            .map(|(i, c)| {
                // Add online status indicator
                let status_indicator = match self.get_contact_status(c) {
                    ContactStatus::Online => "🟢 ",
                    ContactStatus::Away => "🟠 ",
                    ContactStatus::Offline => "⚪ ",
                };

                // Get the resources for this contact
                let resources = self.get_resources(c);
                let resources_text = if !resources.is_empty() {
                    format!(" ({})", resources.join(", "))
                } else {
                    String::new()
                };

                let content = if i == self.current_contact_index {
                    format!("> {}{}{}", status_indicator, c, resources_text)
                } else {
                    format!("  {}{}{}", status_indicator, c, resources_text)
                };
                let style = if self.unread_contacts.contains(c) {
                    Style::default().add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(content).style(style)
            })
            .collect();

        let contacts_list = List::new(contacts).block(
            Block::default()
                .title("Contacts (Tab to focus)")
                .borders(Borders::ALL)
                .border_style(match self.active_tab {
                    Tab::Contacts => theme.focused_border_style(),
                    _ => Style::default(),
                }),
        );
        frame.render_widget(contacts_list, chunks[0]);

        // Draw messages (filtered to active contact only)
        let filtered_messages: Vec<&Message> = self
            .messages
            .iter()
            .filter(|message| self.message_is_in_active_conversation(message))
            .filter(|message| {
                !(self.system_messages_hidden
                    && matches!(
                        message.direction,
                        chatterbox::models::Direction::System { .. }
                    ))
            })
            .collect();
        let filtered_owned: Vec<Message> = filtered_messages.into_iter().cloned().collect();
        draw_messages(frame, &filtered_owned, chat_chunks[0], self);

        // Draw input box
        let input_title = if let Some(reply) = &self.replying_to {
            format!(
                "Replying to {}: {} (Esc cancels)",
                reply.sender,
                single_line_preview(&reply.content, 40)
            )
        } else {
            "Message".to_string()
        };
        let input_block = Block::default()
            .title(input_title)
            .borders(Borders::ALL)
            .border_style(match self.active_tab {
                Tab::Messages => theme.focused_border_style(),
                _ => Style::default(),
            });

        let (input_scroll, input_cursor) = input_scroll_and_cursor(&self.input, chat_chunks[1]);
        let input_widget = Paragraph::new(self.input.value())
            .block(input_block)
            .style(Style::default())
            .scroll((0, input_scroll));
        frame.render_widget(input_widget, chat_chunks[1]);

        // Draw help line
        let omemo_status_text = if self.omemo_enabled {
            "enabled"
        } else {
            "disabled"
        };
        let omemo_status_style = if self.omemo_enabled {
            theme.foreground(Color::Green)
        } else {
            theme.foreground(Color::Red)
        };
        let notification_status_text = if self.os_notifications_enabled {
            "on"
        } else {
            "off"
        };
        let notification_status_style = if self.os_notifications_enabled {
            theme.foreground(Color::Green)
        } else {
            theme.foreground(Color::Red)
        };

        let help_spans = vec![
            Span::styled(
                " ESC confirm quit | TAB switch | Ctrl+H help | Ctrl+T themes | Ctrl+A add | Ctrl+O OMEMO [",
                theme.foreground(Color::Gray),
            ),
            Span::styled(omemo_status_text, omemo_status_style),
            Span::styled(
                "] | Ctrl+N notifications [",
                theme.foreground(Color::Gray),
            ),
            Span::styled(notification_status_text, notification_status_style),
            Span::styled(
                "] | ↑/↓ reply | Fn+↑/↓ scroll",
                theme.foreground(Color::Gray),
            ),
        ];

        let help = Paragraph::new(Line::from(help_spans));
        frame.render_widget(help, chat_chunks[2]);

        // Set cursor position
        if matches!(self.active_tab, Tab::Messages)
            && !self.quit_confirmation
            && self.theme_picker.is_none()
        {
            frame.set_cursor_position(input_cursor);
        }

        // Draw key confirmation popup if active
        if let Some(key_conf) = &self.key_confirmation {
            draw_key_confirmation(frame, key_conf, size, theme);
        }

        // Draw add contact dialog if active
        if let Some(dialog) = &self.contact_add_dialog {
            draw_add_contact_dialog(frame, dialog, size, theme);
        }

        // Draw contact remove dialog if active
        if let Some(dialog) = &self.contact_remove_dialog {
            draw_contact_remove_dialog(frame, dialog, size, theme);
        }

        // Draw help dialog if active
        if let Some(dialog) = &self.help_dialog {
            draw_help_dialog(frame, dialog, size, theme);
        }

        // Draw device fingerprints dialog if active
        if let Some(dialog) = &self.device_fingerprints_dialog {
            draw_device_fingerprints_dialog(frame, dialog, size, theme);
        }

        // Draw friend request notification if active
        if let Some(notification) = &self.friend_request_notification {
            info!(
                "UI: Friend request notification is active for contact: {}",
                notification.contact
            );
            draw_friend_request_notification(frame, notification, size, theme);
        } else {
            // This could spam the logs, so it's commented out, but useful for debugging
            // log::debug!("UI: No friend request notification active during this render");
        }

        // Toasts are deliberately rendered as passive overlays. They do not
        // change focus or participate in input handling, so the user can keep
        // typing while one is visible.
        draw_toasts(frame, &self.toasts, chunks[1], theme);

        if let Some(dialog) = &self.theme_picker {
            draw_theme_picker(frame, dialog, size, theme);
        }

        if self.quit_confirmation {
            draw_quit_confirmation(frame, size, theme);
        }
    }

    pub fn remove_last_message(&mut self) {
        self.messages.pop();
    }

    pub fn clear_messages(&mut self) {
        self.messages.clear();
        self.selected_message_id = None;
        self.replying_to = None;
        self.message_scroll_offset.set(None);
        self.max_message_scroll.set(0);
        self.keep_scroll_at_top.set(false);
        self.older_history_loading = false;
        self.history_loading_frame.set(0);
        self.has_older_history = true;
    }

    pub fn oldest_message_cursor(&self, contact: &str) -> Option<(String, i64)> {
        let contact = Self::get_base_jid(contact);
        self.messages
            .iter()
            .filter(|message| {
                !matches!(
                    message.direction,
                    chatterbox::models::Direction::System { .. }
                )
                    && (Self::get_base_jid(&message.sender_id) == contact
                        || Self::get_base_jid(&message.recipient_id) == contact)
            })
            .min_by_key(|message| message.timestamp.get())
            .map(|message| (message.id.clone(), message.timestamp.get()))
    }

    pub fn finish_older_history_load(&mut self, contact: &str, has_older: bool) {
        if Self::get_base_jid(&self.contact) == Self::get_base_jid(contact) {
            self.older_history_loading = false;
            self.history_loading_frame.set(0);
            self.has_older_history = has_older;
        }
    }

    pub fn keep_scroll_at_top(&self) {
        self.keep_scroll_at_top.set(true);
    }

    pub fn is_history_loading(&self) -> bool {
        self.older_history_loading
    }

    pub fn begin_history_loading(&mut self) {
        self.older_history_loading = true;
        self.history_loading_frame.set(0);
    }

    pub fn finish_local_history_loading(&mut self) {
        self.older_history_loading = false;
        self.history_loading_frame.set(0);
    }

    pub fn advance_history_loading_animation(&self) {
        self.history_loading_frame
            .set((self.history_loading_frame.get() + 1) % 8);
    }

    pub fn update_contact_status(&mut self, contact_id: &str, status: ContactStatus) {
        // Store status using the base JID
        let base_jid = Self::get_base_jid(contact_id);
        self.contact_status.insert(base_jid, status);
    }

    pub fn get_contact_status(&self, contact_id: &str) -> ContactStatus {
        // Get status using the base JID
        let base_jid = Self::get_base_jid(contact_id);
        self.contact_status
            .get(&base_jid)
            .cloned()
            .unwrap_or(ContactStatus::Offline)
    }

    // New methods for typing indicators
    pub fn update_typing_status(&mut self, contact_id: &str, status: TypingStatus) {
        // Store typing status using the base JID
        let base_jid = Self::get_base_jid(contact_id);
        self.typing_states
            .insert(base_jid, (status, chrono::Utc::now()));
    }

    // Check and clear typing states older than the timeout duration
    pub fn clean_typing_states(&mut self, timeout_secs: i64) -> bool {
        let now = chrono::Utc::now();
        let mut to_remove = Vec::new();

        for (jid, (status, timestamp)) in &self.typing_states {
            // Only auto-expire Composing and Paused states
            if (*status == TypingStatus::Composing || *status == TypingStatus::Paused)
                && (now - *timestamp).num_seconds() > timeout_secs
            {
                to_remove.push(jid.clone());
            }
        }

        let changed = !to_remove.is_empty();
        for jid in to_remove {
            self.typing_states.remove(&jid);
        }

        changed
    }

    // Reset typing status when a message is received from contact
    pub fn message_received_from(&mut self, contact_id: &str) {
        // When we receive a message, clear any typing status
        let base_jid = Self::get_base_jid(contact_id);
        self.typing_states.remove(&base_jid);
    }

    pub fn get_active_contact(&self) -> String {
        self.contact.clone()
    }

    /// Returns whether OMEMO encryption is currently enabled for conversations
    ///
    /// This setting can be toggled by the user with Ctrl+O
    pub fn is_omemo_enabled(&self) -> bool {
        self.omemo_enabled
    }

    /// Returns whether OS notifications are currently enabled.
    pub fn os_notifications_enabled(&self) -> bool {
        self.os_notifications_enabled
    }

    pub fn set_os_notifications_enabled(&mut self, enabled: bool) {
        self.os_notifications_enabled = enabled;
    }

    /// Applies a theme, including the saved choice before the first frame is drawn.
    pub fn set_theme(&mut self, theme: Theme) {
        self.theme = theme;
    }

    /// Returns whether system messages are hidden from the message list (Ctrl+L).
    pub fn system_messages_hidden(&self) -> bool {
        self.system_messages_hidden
    }

    pub fn set_system_messages_hidden(&mut self, hidden: bool) {
        self.system_messages_hidden = hidden;
    }

    /// Sets the message carbons state shown in the top-right corner.
    pub fn set_carbons_enabled(&mut self, enabled: bool) {
        self.carbons_enabled = enabled;
    }

    /// Returns whether the terminal currently reports keyboard focus.
    pub fn is_terminal_focused(&self) -> bool {
        self.terminal_focused
    }

    /// Set the connection status to the XMPP server
    ///
    /// # Arguments
    /// * `connected` - true if connected to the XMPP server, false otherwise
    pub fn set_connection_status(&mut self, connected: bool) {
        self.connection_status = connected;
    }

    /// Returns whether the client is currently connected to the XMPP server
    pub fn is_connected(&self) -> bool {
        self.connection_status
    }

    /// Reset/clear the device fingerprints dialog if it's active
    pub fn reset_device_fingerprints_dialog(&mut self) {
        //debug!("UI: Resetting device fingerprints dialog");
        self.device_fingerprints_dialog = None;
    }

    pub fn has_pending_input(&self) -> bool {
        !self.input.value().is_empty()
    }

    // Check and clear friend request notification if it's been shown for enough time
    pub fn clean_friend_request_notifications(&mut self, timeout_secs: i64) -> bool {
        if let Some(notification) = &self.friend_request_notification {
            let now = chrono::Utc::now();
            if (now - notification.timestamp).num_seconds() > timeout_secs {
                debug!(
                    "UI: Auto-dismissing friend request notification for {}",
                    notification.contact
                );
                self.friend_request_notification = None;
                return true;
            }
        } else {
            // Auto-dismissal isn't happening because there's no active notification
            // This is expected most of the time, so we'll use a trace level log
            // debug!("UI: No friend request notification to clean");
        }
        false
    }

    pub fn show_toast(&mut self, message: impl Into<String>) {
        self.toasts.push(Toast {
            message: message.into(),
            timestamp: chrono::Utc::now(),
        });
        // Keep a burst of background updates from covering the whole corner.
        if self.toasts.len() > 3 {
            self.toasts.remove(0);
        }
    }

    pub fn remove_last_toast(&mut self) {
        self.toasts.pop();
    }

    pub fn clean_toasts(&mut self, timeout_secs: i64) -> bool {
        let before = self.toasts.len();
        let now = chrono::Utc::now();
        self.toasts
            .retain(|toast| (now - toast.timestamp).num_seconds() <= timeout_secs);
        before != self.toasts.len()
    }

}

/// Splits a text line into ratatui spans, styling any URLs with an underline
/// so Ghostty (and other terminals) can identify them as clickable links.
fn spans_for_line(text: &str, base_style: Style, theme: Theme) -> Line<'static> {
    let link_style = theme
        .foreground(Color::Cyan)
        .add_modifier(Modifier::UNDERLINED);
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut rest = text;
    loop {
        let url_start = match (rest.find("http://"), rest.find("https://")) {
            (None, None) => {
                if !rest.is_empty() {
                    spans.push(Span::styled(rest.to_owned(), base_style));
                }
                break;
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (Some(a), Some(b)) => a.min(b),
        };
        if url_start > 0 {
            spans.push(Span::styled(rest[..url_start].to_owned(), base_style));
        }
        let after = &rest[url_start..];
        let url_len = after
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(after.len());
        spans.push(Span::styled(after[..url_len].to_owned(), link_style));
        rest = &rest[url_start + url_len..];
    }
    Line::from(spans)
}

fn quoted_reply_body(quoted_content: &str, response_content: &str) -> String {
    let quote = quoted_content
        .lines()
        .map(|line| {
            if line.is_empty() {
                ">".to_string()
            } else {
                format!("> {}", line)
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let quote = if quote.is_empty() {
        ">".to_string()
    } else {
        quote
    };
    format!("{}\n\n{}", quote, response_content)
}

fn single_line_preview(content: &str, max_chars: usize) -> String {
    let flattened = content.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = flattened.chars();
    let preview = chars.by_ref().take(max_chars).collect::<String>();
    if chars.next().is_some() {
        format!("{}…", preview)
    } else {
        preview
    }
}

/// For a single-line `input` drawn in a bordered box occupying `area`, returns
/// the horizontal scroll for its `Paragraph` and the screen position for the
/// cursor, so text wider than the box scrolls instead of running off-screen.
/// Both are measured in terminal columns, so wide characters (emoji, CJK) fit.
fn input_scroll_and_cursor(input: &Input, area: Rect) -> (u16, Position) {
    // Two columns for the borders, plus one so the cursor fits after the last character.
    let visible_width = area.width.saturating_sub(3) as usize;
    let scroll = input.visual_scroll(visible_width);
    let cursor_column = input
        .visual_cursor()
        .saturating_sub(scroll)
        .min(visible_width) as u16;
    (
        scroll.min(u16::MAX as usize) as u16,
        Position::new(area.x + 1 + cursor_column, area.y + 1),
    )
}

fn draw_messages(f: &mut Frame, messages: &[Message], area: Rect, ui: &ChatUI) {
    let theme = ui.theme;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(1),    // Messages
            Constraint::Length(1), // Typing indicator
        ])
        .split(area);

    let wrap_width = area.width.saturating_sub(2) as usize; // Account for borders

    let mut message_lines: Vec<Line<'static>> = Vec::new();
    let mut selected_line_range = None;
    for message in messages {
        let message_start = message_lines.len();
        let datetime = chrono::DateTime::from_timestamp_millis(message.timestamp.get())
            .unwrap_or_else(|| chrono::Utc::now());

        let now = chrono::Utc::now();
        let _is_today = datetime.date_naive() == now.date_naive();

        let timestamp = datetime.format("%Y-%m-%d %H:%M").to_string();

        // Add encryption indicator based on whether this specific message was encrypted
        let encryption_indicator = if message.encrypted { " 🔒" } else { " ❌" };
        let prefix = match &message.direction {
            chatterbox::models::Direction::Outgoing { .. } => {
                format!("[{}] You{}: ", timestamp, encryption_indicator)
            }
            chatterbox::models::Direction::System { .. } => {
                format!("[{}] System: ", timestamp)
            }
            chatterbox::models::Direction::Incoming { from } => {
                format!("[{}] {}{}: ", timestamp, from, encryption_indicator)
            }
        };

        // Simplified status indicator using ticks clearly
        let status_indicator = match &message.direction {
            chatterbox::models::Direction::Outgoing { .. } => match message.delivery_status {
                DeliveryStatus::Sending => "", // no tick yet
                DeliveryStatus::Sent => " ✓",
                DeliveryStatus::Delivered => " ✓✓",
                DeliveryStatus::Read => " ✓✓✓",
                DeliveryStatus::Stored => " 📥",
                DeliveryStatus::Failed => " ❌",
                DeliveryStatus::Unknown => "",
            },
            _ => "",
        };

        let selected = ui.selected_message_id.as_deref() == Some(message.id.as_str());
        let selection_marker = if selected { "▶ " } else { "" };
        let full_content = format!(
            "{}{}{}{}",
            selection_marker, prefix, message.content, status_indicator
        );

        // Use textwrap to wrap the content. NoHyphenation prevents URLs from
        // being broken at hyphens, which would defeat terminal URL detection.
        let wrapped_lines: Vec<String> = wrap(
            &full_content,
            Options::new(wrap_width).word_splitter(WordSplitter::NoHyphenation),
        )
        .into_iter()
        .map(|line| line.into_owned())
        .collect();

        let style = if matches!(
            message.direction,
            chatterbox::models::Direction::System { .. }
        ) {
            theme.foreground(Color::Gray)
        } else if matches!(
            message.direction,
            chatterbox::models::Direction::Outgoing { .. }
        ) {
            match message.delivery_status {
                DeliveryStatus::Failed => theme.foreground(Color::Red),
                DeliveryStatus::Delivered | DeliveryStatus::Read => theme.foreground(Color::Green),
                DeliveryStatus::Sent | DeliveryStatus::Sending => theme.foreground(Color::Blue),
                DeliveryStatus::Stored => theme.foreground(Color::Yellow),
                _ => Style::default(),
            }
        } else {
            Style::default()
        };
        let line_style = if selected {
            style.patch(theme.selection_style(Color::DarkGray))
        } else {
            style
        };

        message_lines.extend(wrapped_lines.into_iter().map(|line| {
            if line.contains("http://") || line.contains("https://") {
                spans_for_line(&line, line_style, theme)
            } else {
                Line::from(line).style(line_style)
            }
        }));

        if selected {
            selected_line_range = Some((message_start, message_lines.len()));
        }
    }

    // Add connection status icon to the title
    let connection_icon = if ui.is_connected() { "🔌 " } else { "❌ " };
    let scroll_indicator = if ui.message_scroll_offset.get().is_some() {
        " [scrolled - Fn+End to jump to latest]"
    } else {
        ""
    };
    let selection_indicator = if ui.selected_message_id.is_some() {
        " [↑/↓ select, Enter reply, Esc cancel]"
    } else {
        ""
    };
    let title = format!(
        "{}Messages{}{}",
        connection_icon, scroll_indicator, selection_indicator
    );
    let loading_indicator = if ui.older_history_loading {
        const BAR: [&str; 8] = [
            "[>       ]",
            "[=>      ]",
            "[==>     ]",
            "[===>    ]",
            "[ ===>   ]",
            "[  ===>  ]",
            "[   ===> ]",
            "[    ===>]",
        ];
        format!(" {} Loading history", BAR[ui.history_loading_frame.get()])
    } else {
        String::new()
    };
    let title = format!("{}{}", title, loading_indicator);

    // Scroll by rendered terminal lines, rather than message indices. This
    // keeps long wrapped messages and short messages equally scrollable.
    let viewport_height = chunks[0].height.saturating_sub(2) as usize;
    let max_scroll = message_lines.len().saturating_sub(viewport_height);
    ui.max_message_scroll.set(max_scroll);
    let scroll_from_bottom = if ui.keep_scroll_at_top.get() {
        ui.message_scroll_offset.set(Some(max_scroll));
        ui.keep_scroll_at_top.set(false);
        max_scroll
    } else {
        ui.message_scroll_offset.get().unwrap_or(0).min(max_scroll)
    };
    let mut scroll_from_top = max_scroll.saturating_sub(scroll_from_bottom);
    if let Some((selected_start, selected_end)) = selected_line_range {
        if selected_start < scroll_from_top {
            scroll_from_top = selected_start;
        } else if selected_end > scroll_from_top + viewport_height {
            scroll_from_top = selected_end.saturating_sub(viewport_height);
        }

        let adjusted_from_bottom = max_scroll.saturating_sub(scroll_from_top);
        ui.message_scroll_offset
            .set((adjusted_from_bottom > 0).then_some(adjusted_from_bottom));
    }

    let (carbons_status, carbons_style) = if ui.carbons_enabled {
        ("enabled", theme.foreground(Color::Green))
    } else {
        ("disabled", theme.foreground(Color::Red))
    };
    let carbons_indicator = Line::from(vec![
        Span::styled("Ctrl+P carbons [", theme.foreground(Color::Gray)),
        Span::styled(carbons_status, carbons_style),
        Span::styled("]", theme.foreground(Color::Gray)),
    ])
    .right_aligned();
    // ratatui draws left titles over right ones, so only show the indicator
    // when it fits beside the left title (which grows while scrolling etc.).
    let title_room = chunks[0].width.saturating_sub(2) as usize;
    let show_carbons =
        Line::from(title.as_str()).width() + 1 + carbons_indicator.width() <= title_room;
    let mut messages_block = Block::default().borders(Borders::ALL).title(title);
    if show_carbons {
        messages_block = messages_block.title_top(carbons_indicator);
    }

    let messages_widget = Paragraph::new(Text::from(message_lines))
        .block(messages_block)
        .scroll((scroll_from_top.min(u16::MAX as usize) as u16, 0));
    f.render_widget(messages_widget, chunks[0]);

    // Typing indicator row (chunks[1]) ----------------------------------------
    let typing_text = {
        let base = ChatUI::get_base_jid(&ui.contact);
        if let Some((status, _)) = ui.typing_states.get(&base) {
            let display = base.split('@').next().unwrap_or(&base);
            match status {
                TypingStatus::Composing => {
                    // Animate the trailing dots: cycle through 1-3 every ~400 ms.
                    let dots_phase =
                        (chrono::Utc::now().timestamp_subsec_millis() / 400) % 3 + 1;
                    let dots = ".".repeat(dots_phase as usize);
                    Some((
                        format!(" ✍  {} is typing{}", display, dots),
                        theme.foreground(Color::DarkGray),
                    ))
                }
                TypingStatus::Paused => Some((
                    format!(" ✍  {} has paused", display),
                    match theme {
                        Theme::Dark => theme
                            .foreground(Color::DarkGray)
                            .add_modifier(Modifier::DIM),
                        Theme::Light | Theme::Sepia => theme.base_style(),
                    },
                )),
                _ => None,
            }
        } else {
            None
        }
    };
    if let Some((text, style)) = typing_text {
        f.render_widget(Paragraph::new(text).style(style), chunks[1]);
    }
}

fn draw_theme_picker(frame: &mut Frame, dialog: &ThemePicker, area: Rect, theme: Theme) {
    let width = 46.min(area.width);
    let height = (Theme::ALL.len() as u16 + 2).min(area.height);
    let popup_area = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let items = Theme::ALL
        .into_iter()
        .map(|theme| ListItem::new(theme.name()));
    let list = List::new(items)
        .block(
            Block::default()
                .title("Themes")
                .title_bottom(Line::from(" ↑/↓ preview · Enter select · Esc cancel ").centered())
                .borders(Borders::ALL)
                .border_style(theme.foreground(Color::Cyan))
                .style(theme.base_style()),
        )
        .highlight_symbol("> ")
        .highlight_style(
            theme
                .foreground(Color::White)
                .patch(theme.selection_style(Color::Blue)),
        );
    let mut state = ListState::default().with_selected(Some(dialog.selected));

    frame.render_widget(Clear, popup_area);
    frame.render_stateful_widget(list, popup_area, &mut state);
}

fn draw_quit_confirmation(frame: &mut Frame, area: Rect, theme: Theme) {
    let width = 40.min(area.width);
    let height = 5.min(area.height);
    let popup_area = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let prompt = Paragraph::new("Do you want to quit? Y/N")
        .block(
            Block::default()
                .title("Confirm Quit")
                .borders(Borders::ALL)
                .border_style(theme.foreground(Color::Red)),
        )
        .style(theme.base_style())
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true });

    frame.render_widget(Clear, popup_area);
    frame.render_widget(prompt, popup_area);
}

fn draw_key_confirmation(f: &mut Frame, key_conf: &KeyConfirmation, area: Rect, theme: Theme) {
    let device_info = key_conf
        .device_id
        .as_ref()
        .map_or(String::new(), |id| format!(" (Device ID: {})", id));

    // Size the popup to fit the fingerprint line (border=2, h-margins=4 → 6 overhead cols).
    let fingerprint_line = format!("Key fingerprint: {}", key_conf.fingerprint);
    let desired_popup_width = (fingerprint_line.len() as u16 + 6).max(44);
    let max_popup_width = area.width.saturating_sub(4);
    let popup_width = desired_popup_width.min(max_popup_width);

    // When the terminal is too narrow to show the fingerprint on one line, split it in two.
    let inner_width = popup_width.saturating_sub(6) as usize;
    let fingerprint_lines: Vec<String> = if fingerprint_line.len() <= inner_width {
        vec![fingerprint_line]
    } else {
        // Split the hex-colon string at roughly the midpoint on a colon boundary.
        let fp = &key_conf.fingerprint;
        let mid = fp.len() / 2;
        let split = fp[..mid].rfind(':').map(|i| i + 1).unwrap_or(mid);
        vec![
            "Key fingerprint:".to_string(),
            format!("  {}", &fp[..split.saturating_sub(1)]),
            format!("  {}", &fp[split..]),
        ]
    };

    let mut content: Vec<String> = vec![
        format!("Contact: {}{}", key_conf.contact, device_info),
        "".to_string(),
    ];
    content.extend(fingerprint_lines);
    content.push("".to_string());
    content.push("Do you want to accept this key?".to_string());
    content.push("Press [Y] to accept or [N] to reject".to_string());

    let popup_height = (content.len() as u16 + 2).min(area.height.saturating_sub(4));
    let popup_x = (area.width - popup_width) / 2;
    let popup_y = (area.height - popup_height) / 2;
    let popup_area = Rect::new(popup_x, popup_y, popup_width, popup_height);

    let popup_block = Block::default()
        .title("Unrecognized OMEMO Key")
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Yellow))
        .style(theme.base_style());

    f.render_widget(Clear, popup_area);
    f.render_widget(popup_block, popup_area);

    let inner_area = popup_area.inner(Margin {
        vertical: 1,
        horizontal: 2,
    });

    let content_list = List::new(
        content
            .iter()
            .map(|s| ListItem::new(s.as_str()))
            .collect::<Vec<_>>(),
    )
    .highlight_style(Style::default().add_modifier(Modifier::BOLD));

    f.render_widget(content_list, inner_area);
}

fn draw_add_contact_dialog(f: &mut Frame, dialog: &ContactAddDialog, area: Rect, theme: Theme) {
    // Calculate popup size and position (centered)
    let popup_width = 50.min(area.width - 4);
    let popup_height = 7.min(area.height - 4);

    let popup_x = (area.width - popup_width) / 2;
    let popup_y = (area.height - popup_height) / 2;

    let popup_area = Rect::new(popup_x, popup_y, popup_width, popup_height);

    // Create popup with border
    let popup_block = Block::default()
        .title("Add New Contact")
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Yellow))
        .style(theme.base_style());

    f.render_widget(Clear, popup_area); // Clear the area first
    f.render_widget(popup_block, popup_area);

    // Create inner area for content
    let inner_area = popup_area.inner(Margin {
        vertical: 1,
        horizontal: 2,
    });

    // Split inner area for content and input field
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // Instructions
            Constraint::Length(3), // Input field
        ])
        .split(inner_area);

    // Display instructions
    let instructions = vec![
        "Enter username or full JID (username@domain) of the contact:".to_string(),
        format!(
            "Server: {} (will be used if only username is entered)",
            dialog.server_domain
        ),
    ];

    let instructions_list = List::new(
        instructions
            .iter()
            .map(|s| ListItem::new(s.as_str()))
            .collect::<Vec<_>>(),
    );

    f.render_widget(instructions_list, chunks[0]);

    // Display input field
    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Blue));

    let (input_scroll, input_cursor) = input_scroll_and_cursor(&dialog.input, chunks[1]);
    let input_widget = Paragraph::new(dialog.input.value())
        .block(input_block)
        .style(Style::default())
        .scroll((0, input_scroll));

    f.render_widget(input_widget, chunks[1]);

    // Set cursor position in the input field
    f.set_cursor_position(input_cursor);
}

fn draw_contact_remove_dialog(
    f: &mut Frame,
    dialog: &ContactRemoveDialog,
    area: Rect,
    theme: Theme,
) {
    // Calculate popup size and position (centered)
    let popup_width = 60.min(area.width - 4); // Increased from 50 to 60
    let popup_height = 8.min(area.height - 4); // Increased from 6 to 8

    let popup_x = (area.width - popup_width) / 2;
    let popup_y = (area.height - popup_height) / 2;

    let popup_area = Rect::new(popup_x, popup_y, popup_width, popup_height);

    // Create popup with border
    let popup_block = Block::default()
        .title("Confirm Contact Removal")
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Red))
        .style(theme.base_style());

    f.render_widget(Clear, popup_area); // Clear the area first
    f.render_widget(popup_block, popup_area);

    // Create inner area for content
    let inner_area = popup_area.inner(Margin {
        vertical: 1,
        horizontal: 2,
    });

    // Prepare the content
    let content = vec![
        format!(
            "Are you sure you want to remove contact '{}'?",
            dialog.contact
        ),
        "".to_string(),
        "This will remove the contact from your roster.".to_string(),
        "This action cannot be undone.".to_string(), // Added extra explanation line
        "".to_string(),
        "Press [Y] to confirm or [N]/[ESC] to cancel".to_string(),
    ];

    // Display content as a list
    let content_list = List::new(
        content
            .iter()
            .map(|s| ListItem::new(s.as_str()))
            .collect::<Vec<_>>(),
    )
    .highlight_style(Style::default().add_modifier(Modifier::BOLD));

    f.render_widget(content_list, inner_area);
}

fn draw_help_dialog(f: &mut Frame, dialog: &HelpDialog, area: Rect, theme: Theme) {
    // Create the shortcuts list
    let shortcuts = vec![
        ("General", ""),
        ("ESC", "Cancel selection/reply, otherwise confirm quit"),
        ("Tab", "Switch between Messages and Contacts"),
        ("Ctrl+S", "Toggle sidebar (contacts panel) visibility"),
        ("Ctrl+H", "Show this help dialog"),
        ("Ctrl+T", "Choose a theme (live preview with ↑/↓)"),
        ("", ""),
        ("Contacts Navigation", ""),
        (
            "↑/↓",
            "Navigate through contacts (when Contacts tab is active)",
        ),
        ("", ""),
        ("Contacts Management", ""),
        ("Ctrl+A", "Add a new contact"),
        ("Ctrl+D", "Delete/remove current contact"),
        ("", ""),
        ("Messages", ""),
        ("Enter", "Choose selected reply or send composed message"),
        ("↑/↓", "Select a message to quote in a reply"),
        ("Fn+↑/↓", "Scroll message history"),
        ("Ctrl+L", "Show/hide system messages"),
        ("", ""),
        ("Security", ""),
        ("Ctrl+O", "Toggle OMEMO encryption for current conversation"),
        (
            "Ctrl+P",
            "Toggle Message Carbons (sync messages between devices)",
        ),
        ("Ctrl+F", "Show device fingerprints dialog"),
        (
            "Ctrl+R",
            "Force OMEMO device list re-fetch for active contact",
        ),
        ("Ctrl+N", "Toggle OS notifications"),
    ];

    // Size the popup to its content, scrolling when the terminal is too short.
    let popup_width = 80.min(area.width.saturating_sub(4));
    let popup_height = (shortcuts.len() as u16 + 2).min(area.height.saturating_sub(2));

    let popup_x = (area.width - popup_width) / 2;
    let popup_y = (area.height - popup_height) / 2;

    let popup_area = Rect::new(popup_x, popup_y, popup_width, popup_height);

    // Create inner area for content
    let inner_area = popup_area.inner(Margin {
        vertical: 1,
        horizontal: 2,
    });

    let max_scroll = shortcuts.len().saturating_sub(inner_area.height as usize);
    dialog.max_scroll.set(max_scroll);
    let scroll = dialog.scroll.min(max_scroll);
    let hint = if max_scroll > 0 {
        " ↑/↓ scroll · any other key closes "
    } else {
        " Press any key to close "
    };

    // Create popup with border
    let popup_block = Block::default()
        .title("Keyboard Shortcuts")
        .title_bottom(Line::from(hint).centered())
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Cyan))
        .style(theme.base_style());

    f.render_widget(Clear, popup_area); // Clear the area first
    f.render_widget(popup_block, popup_area);

    // Convert the shortcuts to ListItems
    let items: Vec<ListItem> = shortcuts
        .iter()
        .skip(scroll)
        .map(|(key, desc)| {
            if desc.is_empty() {
                // If this is a category header or blank line
                if key.is_empty() {
                    // Blank line
                    ListItem::new("")
                } else {
                    // Category header
                    ListItem::new(Text::styled(
                        key.to_string(),
                        theme.foreground(Color::Yellow).add_modifier(Modifier::BOLD),
                    ))
                }
            } else {
                // This is a shortcut entry
                let formatted_key = format!("{:<10}", key);
                let line = Line::from(vec![
                    Span::styled(formatted_key, theme.foreground(Color::Green)),
                    Span::raw(desc.to_string()),
                ]);
                ListItem::new(line)
            }
        })
        .collect();

    // Display the shortcuts list
    let shortcuts_list = List::new(items);
    f.render_widget(shortcuts_list, inner_area);
}

fn draw_device_fingerprints_dialog(
    f: &mut Frame,
    dialog: &DeviceFingerprintsDialog,
    area: Rect,
    theme: Theme,
) {
    // ── popup geometry ────────────────────────────────────────────────────────
    let popup_width = 84u16.min(area.width.saturating_sub(4));
    let contact_rows = dialog.contact_rows.len() as u16;
    let own_rows = dialog.own_rows.len() as u16;
    // header + contact section header + table header + rows + gap + own section
    // header + table header + rows + footer
    let popup_height =
        (4 + contact_rows.max(1) + 4 + own_rows.max(1) + 4).min(area.height.saturating_sub(4));
    let popup_x = (area.width.saturating_sub(popup_width)) / 2;
    let popup_y = (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(popup_x, popup_y, popup_width, popup_height);

    f.render_widget(Clear, popup_area);
    let outer_block = Block::default()
        .title(" OMEMO Keys  ↑/↓ navigate · Space toggle trust · Esc close ")
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Blue))
        .style(theme.base_style());
    f.render_widget(outer_block, popup_area);

    let inner = popup_area.inner(Margin {
        vertical: 1,
        horizontal: 1,
    });

    // ── helper: format a fingerprint to fit in `w` chars ─────────────────────
    fn fmt_fp(fp: &str, w: usize) -> String {
        // strip spaces → re-chunk into groups of 4 hex chars separated by spaces
        let hex: String = fp.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let grouped: String = hex
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ");
        if grouped.len() > w {
            format!("{}…", &grouped[..w.saturating_sub(1)])
        } else {
            grouped
        }
    }

    // ── trust slider helper ───────────────────────────────────────────────────
    fn trust_cell(trust: &TrustLevel) -> (String, Color) {
        match trust {
            TrustLevel::Trusted | TrustLevel::Verified => {
                ("────● Trusted".to_string(), Color::Green)
            }
            TrustLevel::Untrusted => ("●──── Blocked".to_string(), Color::Red),
            TrustLevel::Undecided => ("──?── Unknown".to_string(), Color::Yellow),
        }
    }

    // ── column widths ─────────────────────────────────────────────────────────
    // | device_id (9) | fingerprint (fill) | trust (13) |
    let widths = [
        Constraint::Length(9),
        Constraint::Fill(1),
        Constraint::Length(13),
    ];
    let fp_width = (inner.width as usize).saturating_sub(9 + 13 + 4); // approx

    // ── layout: split inner vertically ───────────────────────────────────────
    let contact_table_height = 2 + contact_rows.max(1); // header row + data rows
    let gap = 1u16;
    let own_table_height = 2 + own_rows.max(1);
    let footer_height = 1u16;
    let sections = Layout::vertical([
        Constraint::Length(contact_table_height),
        Constraint::Length(gap),
        Constraint::Length(own_table_height),
        Constraint::Min(footer_height),
    ])
    .split(inner);

    // ── contact-device table ──────────────────────────────────────────────────
    let header_style = theme
        .foreground(Color::Magenta)
        .add_modifier(Modifier::BOLD);
    let contact_title = dialog.contact_jid.as_deref().unwrap_or("Contact devices");
    let contact_rows_rendered: Vec<Row> = if dialog.contact_rows.is_empty() {
        vec![Row::new(vec![
            Cell::from(""),
            Cell::from("No OMEMO devices found for this contact")
                .style(theme.foreground(Color::DarkGray)),
            Cell::from(""),
        ])]
    } else {
        dialog
            .contact_rows
            .iter()
            .map(|(dev, fp, trust)| {
                let (trust_text, trust_color) = trust_cell(trust);
                Row::new(vec![
                    Cell::from(dev.as_str()),
                    Cell::from(fmt_fp(fp, fp_width)),
                    Cell::from(Span::styled(trust_text, theme.foreground(trust_color))),
                ])
            })
            .collect()
    };

    let n_contact = dialog.contact_rows.len();
    let mut contact_state = TableState::default();
    if !dialog.contact_rows.is_empty() && dialog.selected_row < n_contact {
        contact_state.select(Some(dialog.selected_row));
    }

    let contact_table = Table::new(contact_rows_rendered, widths)
        .header(Row::new(vec!["Device", "Fingerprint", "Trust"]).style(header_style))
        .block(
            Block::default()
                .title(Span::styled(
                    contact_title,
                    theme.foreground(Color::Magenta),
                ))
                .borders(Borders::NONE),
        )
        .row_highlight_style(
            theme
                .foreground(Color::White)
                .patch(theme.selection_style(Color::Blue)),
        )
        .highlight_symbol(">> ");

    f.render_stateful_widget(contact_table, sections[0], &mut contact_state);

    // ── own-device table ──────────────────────────────────────────────────────
    let own_header_style = theme.foreground(Color::Cyan).add_modifier(Modifier::BOLD);
    let own_rows_rendered: Vec<Row> = if dialog.own_rows.is_empty() {
        vec![Row::new(vec![
            Cell::from(""),
            Cell::from("No own devices found").style(theme.foreground(Color::DarkGray)),
            Cell::from(""),
        ])]
    } else {
        dialog
            .own_rows
            .iter()
            .map(|(dev, fp, trust, is_current)| {
                let dev_text = if *is_current {
                    format!("{} *", dev) // asterisk marks current device
                } else {
                    dev.clone()
                };
                let dev_style = if *is_current {
                    theme.foreground(Color::Yellow).add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                let (trust_text, trust_color) = if *is_current {
                    ("(this device)".to_string(), Color::Yellow)
                } else {
                    trust_cell(trust)
                };
                Row::new(vec![
                    Cell::from(Span::styled(dev_text, dev_style)),
                    Cell::from(fmt_fp(fp, fp_width)),
                    Cell::from(Span::styled(trust_text, theme.foreground(trust_color))),
                ])
            })
            .collect()
    };

    // Selection within own section
    let mut own_state = TableState::default();
    if dialog.selected_row >= n_contact {
        let own_idx = dialog.selected_row - n_contact;
        if own_idx < dialog.own_rows.len() {
            own_state.select(Some(own_idx));
        }
    }

    let own_table = Table::new(own_rows_rendered, widths)
        .header(Row::new(vec!["Device", "Fingerprint", "Trust"]).style(own_header_style))
        .block(
            Block::default()
                .title(Span::styled(
                    "Your devices  (* = this device, cannot change trust)",
                    theme.foreground(Color::Cyan),
                ))
                .borders(Borders::NONE),
        )
        .row_highlight_style(
            theme
                .foreground(Color::White)
                .patch(theme.selection_style(Color::Blue)),
        )
        .highlight_symbol(">> ");

    f.render_stateful_widget(own_table, sections[2], &mut own_state);

    // ── footer hint ───────────────────────────────────────────────────────────
    if !sections[3].is_empty() {
        let hint = Paragraph::new(
            "Space/Enter to toggle trust for selected contact device  ·  Esc to close",
        )
        .style(theme.foreground(Color::DarkGray));
        f.render_widget(hint, sections[3]);
    }
}

fn draw_friend_request_notification(
    f: &mut Frame,
    notification: &FriendRequestNotification,
    area: Rect,
    theme: Theme,
) {
    // Calculate popup size and position (top-right corner)
    let popup_width = 40.min(area.width - 4);
    let popup_height = 5.min(area.height - 4);

    // Position in top-right corner with some margin
    let popup_x = area.width - popup_width - 2;
    let popup_y = 2;

    let popup_area = Rect::new(popup_x, popup_y, popup_width, popup_height);

    // Log when rendering (this will help debug if the popup is being drawn)
    log::info!(
        "UI: Drawing friend request notification popup for contact: {}",
        notification.contact
    );

    // Create popup with border
    let popup_block = Block::default()
        .title("Friend Request Accepted")
        .borders(Borders::ALL)
        .border_style(theme.foreground(Color::Green))
        .style(theme.base_style());

    f.render_widget(Clear, popup_area); // Clear the area first
    f.render_widget(popup_block, popup_area);

    // Create inner area for content
    let inner_area = popup_area.inner(Margin {
        vertical: 1,
        horizontal: 2,
    });

    // Format the content
    let content = vec![
        format!("✅ Friend request from {} was", notification.contact),
        "automatically accepted".to_string(),
    ];

    // Display content as a list
    let content_list = List::new(
        content
            .iter()
            .map(|s| ListItem::new(s.as_str()))
            .collect::<Vec<_>>(),
    )
    .style(theme.foreground(Color::Green));

    f.render_widget(content_list, inner_area);
}

fn draw_toasts(f: &mut Frame, toasts: &[Toast], area: Rect, theme: Theme) {
    if toasts.is_empty() || area.width < 12 || area.height < 5 {
        return;
    }

    let width = 44.min(area.width.saturating_sub(2));
    let right = area.x + area.width;
    let mut y = area.y + 1;

    // Draw newest first, stacked downward from the top-right corner.
    for toast in toasts.iter().rev() {
        let lines = wrap(&toast.message, Options::new(width.saturating_sub(4) as usize));
        let height = (lines.len() as u16 + 2).min(area.height.saturating_sub(1));
        if height < 3 || y + height > area.y + area.height {
            break;
        }

        let toast_area = Rect::new(right - width, y, width, height);
        let text = lines
            .into_iter()
            .map(|line| Line::from(line.into_owned()))
            .collect::<Vec<_>>();
        let widget = Paragraph::new(text)
            .block(
                Block::default()
                    .title("Status")
                    .borders(Borders::ALL)
                    .border_style(theme.foreground(Color::Cyan)),
            )
            .style(theme.foreground(Color::Gray));

        f.render_widget(Clear, toast_area);
        f.render_widget(widget, toast_area);
        y += height + 1;
    }
}

pub fn setup_terminal() -> Result<Terminal<CrosstermBackend<io::Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableFocusChange)?;
    // Alternate scroll mode: the terminal converts scroll-wheel events into
    // Up/Down arrow key sequences without consuming mouse button events, so
    // normal text selection still works.
    io::Write::write_all(&mut stdout, b"\x1b[?1007h")?;
    io::Write::flush(&mut stdout)?;
    let backend = CrosstermBackend::new(stdout);
    let terminal = Terminal::new(backend)?;
    Ok(terminal)
}

pub fn restore_terminal(mut terminal: Terminal<CrosstermBackend<io::Stdout>>) -> Result<()> {
    disable_raw_mode()?;
    let _ = io::Write::write_all(terminal.backend_mut(), b"\x1b[?1007l");
    let _ = io::Write::flush(terminal.backend_mut());
    execute!(
        terminal.backend_mut(),
        DisableFocusChange,
        LeaveAlternateScreen
    )?;
    terminal.show_cursor()?;
    Ok(())
}

fn focus_state_from_event(event: &Event) -> Option<bool> {
    match event {
        Event::FocusGained => Some(true),
        Event::FocusLost => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;

    fn key(code: KeyCode, modifiers: KeyModifiers) -> Event {
        Event::Key(KeyEvent::new(code, modifiers))
    }

    fn chat_ui_with_messages() -> ChatUI {
        let mut ui = ChatUI::new();
        ui.set_active_contact("friend@example.com");
        ui.add_message(Message::incoming_encrypted(
            "first",
            "friend@example.com",
            "first message",
        ));
        ui.add_message(Message::outgoing_encrypted(
            "second",
            "friend@example.com",
            "second message",
        ));
        ui
    }

    #[test]
    fn enter_without_a_valid_contact_does_not_send() {
        for contact in ["", "[Error: Contact setup timed out]"] {
            let mut ui = ChatUI::new();
            ui.contact = contact.to_string();
            ui.input = Input::default().with_value("hi".to_string());

            let command = ui
                .handle_terminal_event(key(KeyCode::Enter, KeyModifiers::NONE))
                .unwrap();

            assert!(command.is_none(), "contact {:?} produced {:?}", contact, command);
            assert_eq!(ui.input.value(), "hi", "typed text must be kept");
            assert!(ui.messages.is_empty());
            assert_eq!(ui.toasts.len(), 1);
        }
    }

    #[test]
    fn page_up_still_scrolls_messages() {
        let mut ui = chat_ui_with_messages();
        ui.max_message_scroll.set(20);

        let command = ui
            .handle_terminal_event(key(KeyCode::PageUp, KeyModifiers::NONE))
            .unwrap();

        assert!(command.is_none());
        assert_eq!(ui.message_scroll_offset.get(), Some(10));
        assert!(ui.selected_message_id.is_none());
    }

    #[test]
    fn arrows_select_messages_for_reply() {
        let mut ui = chat_ui_with_messages();

        ui.handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        assert_eq!(ui.selected_message_id.as_deref(), Some("second"));

        ui.handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        assert_eq!(ui.selected_message_id.as_deref(), Some("first"));

        ui.handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
            .unwrap();
        assert_eq!(ui.selected_message_id.as_deref(), Some("second"));
    }

    fn assert_monochrome_colors(buffer: &ratatui::buffer::Buffer, background: Color) {
        for (y, row) in buffer
            .content
            .chunks(usize::from(buffer.area.width))
            .enumerate()
        {
            let mut covered_columns = 0;
            for (x, cell) in row.iter().enumerate() {
                // Ratatui resets (and does not draw) cells covered by a wide emoji.
                if covered_columns > 0 {
                    covered_columns -= 1;
                    continue;
                }
                assert_eq!(
                    (cell.fg, cell.bg),
                    (Color::Black, background),
                    "cell ({x}, {y}) ({:?}) is not using the expected theme colors",
                    cell.symbol(),
                );
                assert!(!cell.modifier.contains(Modifier::DIM));
                covered_columns = Span::raw(cell.symbol()).width().saturating_sub(1);
            }
        }
    }

    #[test]
    fn ctrl_t_opens_the_theme_picker_with_or_without_a_contact() {
        for with_contact in [false, true] {
            for shortcut in ['t', 'T'] {
                let mut ui = ChatUI::new();
                if with_contact {
                    ui.set_active_contact("friend@example.com");
                }

                let command = ui
                    .handle_terminal_event(key(KeyCode::Char(shortcut), KeyModifiers::CONTROL))
                    .unwrap();

                assert!(command.is_none());
                assert_eq!(ui.theme, Theme::Dark);
                let dialog = ui.theme_picker.as_ref().unwrap();
                assert_eq!(dialog.original_theme, Theme::Dark);
                assert_eq!(dialog.selected, 0);
                assert!(ui.messages.is_empty());
            }
        }
    }

    #[test]
    fn theme_picker_previews_the_whole_screen_and_restores_dark_colors() {
        let mut ui = chat_ui_with_messages();
        ui.add_contact("friend@example.com");
        ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
            .unwrap();
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        let dark_preview = terminal.backend().buffer().clone();

        let command = ui
            .handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
            .unwrap();
        assert!(command.is_none());
        assert_eq!(ui.theme, Theme::Light);
        assert!(ui.theme_picker.is_some());
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        assert_monochrome_colors(buffer, Color::White);
        let rendered = buffer
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("Themes"));
        assert!(rendered.contains("Dark"));
        assert!(rendered.contains("> Light"));
        assert!(rendered.contains("Sepia"));
        assert!(buffer.content.iter().any(|cell| {
            cell.symbol() == ">"
                && cell
                    .modifier
                    .contains(Modifier::BOLD | Modifier::UNDERLINED)
        }));
        let light_preview = buffer.clone();

        let command = ui
            .handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
            .unwrap();
        assert!(command.is_none());
        assert_eq!(ui.theme, Theme::Sepia);
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        assert_monochrome_colors(buffer, Color::Indexed(230));
        let rendered = buffer
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("> Sepia"));

        let command = ui
            .handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        assert!(command.is_none());
        assert_eq!(ui.theme, Theme::Light);
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        assert_eq!(terminal.backend().buffer(), &light_preview);

        let command = ui
            .handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        assert!(command.is_none());
        assert_eq!(ui.theme, Theme::Dark);
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        assert_eq!(terminal.backend().buffer(), &dark_preview);
    }

    #[test]
    fn theme_picker_confirms_and_reopens_the_current_theme() {
        for (selected, theme) in Theme::ALL.into_iter().enumerate() {
            let mut ui = chat_ui_with_messages();
            ui.input = Input::new("unsent draft".to_string());
            ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
                .unwrap();
            for _ in 0..selected {
                ui.handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
                    .unwrap();
            }

            let command = ui
                .handle_terminal_event(key(KeyCode::Enter, KeyModifiers::NONE))
                .unwrap();

            assert!(matches!(
                command,
                Some(crate::commands::UiCommand::SetTheme { theme: selected_theme })
                    if selected_theme == theme
            ));
            assert_eq!(ui.theme, theme);
            assert!(ui.theme_picker.is_none());
            assert_eq!(ui.input.value(), "unsent draft");
            assert_eq!(ui.messages.len(), 2);

            ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
                .unwrap();
            let dialog = ui.theme_picker.as_ref().unwrap();
            assert_eq!(dialog.original_theme, theme);
            assert_eq!(dialog.selected, selected);
        }
    }

    #[test]
    fn escape_cancels_theme_preview_without_quitting() {
        for original_theme in Theme::ALL {
            let mut ui = chat_ui_with_messages();
            ui.set_theme(original_theme);
            ui.input = Input::new("unsent draft".to_string());
            let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            let original_screen = terminal.backend().buffer().clone();
            ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
                .unwrap();
            let direction = match original_theme {
                Theme::Dark => KeyCode::Down,
                Theme::Light | Theme::Sepia => KeyCode::Up,
            };
            let command = ui
                .handle_terminal_event(key(direction, KeyModifiers::NONE))
                .unwrap();
            assert!(command.is_none());
            assert_ne!(ui.theme, original_theme);

            let command = ui
                .handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
                .unwrap();

            assert!(command.is_none());
            assert!(ui.theme_picker.is_none());
            assert!(!ui.quit_confirmation);
            assert_eq!(ui.theme, original_theme);
            assert_eq!(ui.input.value(), "unsent draft");
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            assert_eq!(terminal.backend().buffer(), &original_screen);
        }
    }

    #[test]
    fn restored_theme_is_used_on_the_first_frame() {
        for (theme, background) in [
            (Theme::Light, Color::White),
            (Theme::Sepia, Color::Indexed(230)),
        ] {
            let mut ui = chat_ui_with_messages();
            ui.set_theme(theme);
            let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();

            terminal.draw(|frame| ui.draw(frame)).unwrap();

            assert_monochrome_colors(terminal.backend().buffer(), background);
            ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
                .unwrap();
            let dialog = ui.theme_picker.as_ref().unwrap();
            assert_eq!(dialog.original_theme, theme);
            assert_eq!(Theme::ALL[dialog.selected], theme);
        }
    }

    #[test]
    fn theme_picker_absorbs_unrelated_keys_and_clamps_navigation() {
        let mut ui = chat_ui_with_messages();
        ui.input = Input::new("unsent draft".to_string());
        ui.active_tab = Tab::Contacts;
        ui.selected_message_id = Some("first".to_string());
        ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
            .unwrap();

        for _ in 0..3 {
            ui.handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
                .unwrap();
        }
        assert_eq!(ui.theme_picker.as_ref().unwrap().selected, 0);
        for _ in 0..3 {
            ui.handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
                .unwrap();
        }
        assert_eq!(ui.theme_picker.as_ref().unwrap().selected, 2);

        for (code, modifiers) in [
            (KeyCode::Char('x'), KeyModifiers::NONE),
            (KeyCode::Tab, KeyModifiers::NONE),
            (KeyCode::PageUp, KeyModifiers::NONE),
            (KeyCode::Char('o'), KeyModifiers::CONTROL),
            (KeyCode::Char('f'), KeyModifiers::CONTROL),
            (KeyCode::Char('p'), KeyModifiers::CONTROL),
            (KeyCode::Char('t'), KeyModifiers::CONTROL),
        ] {
            let command = ui.handle_terminal_event(key(code, modifiers)).unwrap();
            assert!(command.is_none());
        }
        assert_eq!(ui.theme, Theme::Sepia);
        assert_eq!(
            ui.theme_picker.as_ref().unwrap().original_theme,
            Theme::Dark
        );
        assert_eq!(ui.input.value(), "unsent draft");
        assert_eq!(ui.messages.len(), 2);
        assert!(ui.omemo_enabled);
        assert!(matches!(ui.active_tab, Tab::Contacts));
        assert_eq!(ui.selected_message_id.as_deref(), Some("first"));
    }

    #[test]
    fn ctrl_c_quits_with_the_theme_picker_open() {
        let mut ui = ChatUI::new();
        ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
            .unwrap();

        let command = ui
            .handle_terminal_event(key(KeyCode::Char('c'), KeyModifiers::CONTROL))
            .unwrap();

        assert!(matches!(command, Some(crate::commands::UiCommand::Quit)));
    }

    fn assert_monochrome_theme_covers_ui(theme: Theme, background: Color) {
        for popup in [
            "none", "help", "add", "remove", "keys", "devices", "friend", "quit",
        ] {
            let mut ui = chat_ui_with_messages();
            ui.theme = theme;
            ui.add_contact("friend@example.com");
            ui.add_message(Message::incoming_encrypted(
                "link",
                "friend@example.com",
                "Visit https://example.com",
            ));
            ui.add_message(Message::system("me", "A system message"));
            ui.selected_message_id = Some("link".to_string());
            ui.show_toast("A background update");
            ui.typing_states.insert(
                "friend@example.com".to_string(),
                (TypingStatus::Paused, chrono::Utc::now()),
            );
            match popup {
                "help" => ui.show_help_dialog(),
                "add" => ui.show_add_contact_dialog("example.com"),
                "remove" => ui.show_contact_remove_dialog("friend@example.com"),
                "keys" => ui.show_key_confirmation("friend@example.com", "ab:cd:ef", Some("123")),
                "devices" => ui.show_device_fingerprints_dialog(
                    "me@example.com".to_string(),
                    vec![
                        (
                            "1".to_string(),
                            "abcd".repeat(16),
                            TrustLevel::Trusted,
                            true,
                        ),
                        (
                            "2".to_string(),
                            "cdef".repeat(16),
                            TrustLevel::Untrusted,
                            false,
                        ),
                    ],
                    Some("friend@example.com".to_string()),
                    vec![("3".to_string(), "1234".repeat(16), TrustLevel::Undecided)],
                ),
                "friend" => ui.show_friend_request_notification("friend@example.com"),
                "quit" => ui.quit_confirmation = true,
                _ => {}
            }
            let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            assert_monochrome_colors(terminal.backend().buffer(), background);
        }
    }

    #[test]
    fn light_theme_covers_dialogs_toasts_links_and_message_selection() {
        assert_monochrome_theme_covers_ui(Theme::Light, Color::White);
    }

    #[test]
    fn sepia_theme_covers_dialogs_toasts_links_and_message_selection() {
        assert_monochrome_theme_covers_ui(Theme::Sepia, Color::Indexed(230));
    }

    #[test]
    fn sepia_uses_256_color_terminal_sequences() {
        let mut ui = chat_ui_with_messages();
        ui.theme = Theme::Sepia;
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        let buffer = terminal.backend().buffer();
        let previous = ratatui::buffer::Buffer::empty(buffer.area);
        let mut output = Vec::new();
        let mut backend = CrosstermBackend::new(&mut output);

        ratatui::backend::Backend::draw(&mut backend, previous.diff(buffer).into_iter()).unwrap();

        let output = String::from_utf8(output).unwrap();
        assert!(
            !output.contains("48;2;"),
            "Sepia must not require unsupported 24-bit RGB background colors",
        );
        if !crossterm::style::Colored::ansi_color_disabled_memoized() {
            assert!(
                output.contains("\x1b[38;5;0;48;5;230m"),
                "Sepia must emit black text on a 256-color pale-yellow background",
            );
        }
    }

    #[test]
    fn dark_theme_preserves_the_original_palette() {
        assert_eq!(Theme::Dark.base_style(), Style::default());
        for color in [
            Color::Gray,
            Color::DarkGray,
            Color::Red,
            Color::Green,
            Color::Blue,
            Color::Yellow,
            Color::Cyan,
            Color::Magenta,
            Color::White,
        ] {
            assert_eq!(Theme::Dark.foreground(color), Style::default().fg(color));
        }
        assert_eq!(
            Theme::Dark.focused_border_style(),
            Style::default().fg(Color::Yellow),
        );
        assert_eq!(
            Theme::Dark.selection_style(Color::DarkGray),
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    }

    #[test]
    fn theme_picker_fits_small_terminals() {
        let mut ui = ChatUI::new();
        ui.handle_terminal_event(key(KeyCode::Char('t'), KeyModifiers::CONTROL))
            .unwrap();
        for (width, height) in [(1, 1), (20, 6), (46, 4), (46, 5)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
        }
    }

    #[test]
    fn selected_message_has_a_visible_marker() {
        let mut ui = chat_ui_with_messages();
        ui.handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();

        terminal.draw(|frame| ui.draw(frame)).unwrap();

        let buffer = terminal.backend().buffer();
        let rendered = buffer
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("▶ "));
    }

    #[test]
    fn selected_message_is_quoted_when_reply_is_sent() {
        let mut ui = chat_ui_with_messages();
        ui.handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        ui.handle_terminal_event(key(KeyCode::Enter, KeyModifiers::NONE))
            .unwrap();
        ui.input = Input::new("my response".to_string());

        let command = ui
            .handle_terminal_event(key(KeyCode::Enter, KeyModifiers::NONE))
            .unwrap();

        match command {
            Some(crate::commands::UiCommand::SendMessage { to, body, .. }) => {
                assert_eq!(to, "friend@example.com");
                assert_eq!(body, "> second message\n\nmy response");
            }
            other => panic!("unexpected command: {:?}", other),
        }
        assert!(ui.replying_to.is_none());
        assert!(ui.input.value().is_empty());
    }

    fn send_via_enter(ui: &mut ChatUI, text: &str) -> String {
        ui.input = Input::new(text.to_string());
        match ui
            .handle_terminal_event(key(KeyCode::Enter, KeyModifiers::NONE))
            .unwrap()
        {
            Some(crate::commands::UiCommand::SendMessage { id, .. })
            | Some(crate::commands::UiCommand::SendPlainMessage { id, .. }) => id,
            other => panic!("unexpected command: {:?}", other),
        }
    }

    #[test]
    fn local_echo_uses_the_id_sent_on_the_wire() {
        let mut ui = chat_ui_with_messages();
        let id = send_via_enter(&mut ui, "hello");

        let echo = ui.messages.iter().find(|m| m.id == id).expect("local echo");
        assert_eq!(echo.content, "hello");
        assert_eq!(echo.delivery_status, DeliveryStatus::Sending);

        let id = send_via_enter(&mut ui, "/plain hi");
        let echo = ui.messages.iter().find(|m| m.id == id).expect("plain echo");
        assert!(!echo.encrypted);
    }

    #[test]
    fn send_confirmation_updates_echo_instead_of_duplicating_it() {
        let mut ui = chat_ui_with_messages();
        let id = send_via_enter(&mut ui, "hello");
        let before = ui.messages.len();

        ui.add_message(Message::outgoing_encrypted(id.clone(), "friend@example.com", "hello"));

        assert_eq!(ui.messages.len(), before);
        let echo = ui.messages.iter().find(|m| m.id == id).unwrap();
        assert_eq!(echo.delivery_status, DeliveryStatus::Sent);
        assert!(echo.encrypted);
    }

    #[test]
    fn send_confirmation_corrects_encryption_flag_of_echo() {
        // The UI expected OMEMO, but the send path fell back to plaintext
        // (e.g. a note-to-self); the lock icon must not be shown.
        let mut ui = chat_ui_with_messages();
        let id = send_via_enter(&mut ui, "hello");
        assert!(ui.messages.iter().find(|m| m.id == id).unwrap().encrypted);

        let mut confirmed = Message::outgoing_plaintext(id.clone(), "friend@example.com", "hello");
        confirmed.delivery_status = DeliveryStatus::Sending;
        ui.add_message(confirmed);

        assert!(!ui.messages.iter().find(|m| m.id == id).unwrap().encrypted);
    }

    #[test]
    fn late_delivery_receipt_updates_status_only() {
        let mut ui = chat_ui_with_messages();
        let id = send_via_enter(&mut ui, "hello");
        ui.add_message(Message::outgoing_encrypted(id.clone(), "friend@example.com", "hello"));
        // Receipt arrives long after the 60 s content-match window.
        let echo = ui.messages.iter_mut().find(|m| m.id == id).unwrap();
        echo.timestamp.0 -= 6 * 60_000;
        let timestamp = echo.timestamp.0;
        let before = ui.messages.len();

        assert!(ui.update_delivery_status(&id, DeliveryStatus::Delivered));

        assert_eq!(ui.messages.len(), before);
        let echo = ui.messages.iter().find(|m| m.id == id).unwrap();
        assert_eq!(echo.delivery_status, DeliveryStatus::Delivered);
        assert_eq!(echo.timestamp.0, timestamp);
        assert!(echo.encrypted);
    }

    #[test]
    fn status_update_for_unknown_message_adds_nothing() {
        let mut ui = chat_ui_with_messages();
        let before = ui.messages.len();

        assert!(!ui.update_delivery_status("not-displayed", DeliveryStatus::Delivered));
        assert_eq!(ui.messages.len(), before);
    }

    #[test]
    fn quoted_reply_preserves_multiline_quote_formatting() {
        assert_eq!(
            quoted_reply_body("line one\n\nline three", "reply"),
            "> line one\n>\n> line three\n\nreply"
        );
    }

    #[test]
    fn escape_opens_quit_confirmation_popup() {
        let mut ui = chat_ui_with_messages();

        let command = ui
            .handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
            .unwrap();
        assert!(command.is_none());

        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|frame| ui.draw(frame)).unwrap();
        let rendered = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("Do you want to quit? Y/N"));
    }

    #[test]
    fn quit_confirmation_accepts_yes_case_insensitively() {
        for answer in ['y', 'Y'] {
            let mut ui = chat_ui_with_messages();
            ui.handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
                .unwrap();

            let command = ui
                .handle_terminal_event(key(KeyCode::Char(answer), KeyModifiers::NONE))
                .unwrap();

            assert!(matches!(command, Some(crate::commands::UiCommand::Quit)));
            assert!(!ui.quit_confirmation);
        }
    }

    #[test]
    fn quit_confirmation_cancels_without_changing_the_draft() {
        for answer in [KeyCode::Char('n'), KeyCode::Char('N'), KeyCode::Esc] {
            let mut ui = chat_ui_with_messages();
            ui.input = Input::new("unsent draft".to_string());
            ui.handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
                .unwrap();

            for ignored in [KeyCode::Char('x'), KeyCode::Enter, KeyCode::Tab] {
                let command = ui
                    .handle_terminal_event(key(ignored, KeyModifiers::NONE))
                    .unwrap();
                assert!(command.is_none());
                assert!(ui.quit_confirmation);
            }

            let command = ui
                .handle_terminal_event(key(answer, KeyModifiers::NONE))
                .unwrap();
            assert!(command.is_none());
            assert!(!ui.quit_confirmation);
            assert_eq!(ui.input.value(), "unsent draft");
            assert!(matches!(ui.active_tab, Tab::Messages));
        }
    }

    #[test]
    fn quit_confirmation_takes_priority_over_a_new_key_prompt() {
        let mut ui = chat_ui_with_messages();
        ui.handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
            .unwrap();
        ui.show_key_confirmation("friend@example.com", "fingerprint", None);

        let command = ui
            .handle_terminal_event(key(KeyCode::Char('y'), KeyModifiers::NONE))
            .unwrap();

        assert!(matches!(command, Some(crate::commands::UiCommand::Quit)));
        assert!(ui.key_confirmation.is_some());
    }

    #[test]
    fn escape_cancels_reply_before_quitting() {
        let mut ui = chat_ui_with_messages();
        ui.handle_terminal_event(key(KeyCode::Up, KeyModifiers::NONE))
            .unwrap();
        ui.handle_terminal_event(key(KeyCode::Enter, KeyModifiers::NONE))
            .unwrap();

        let cancel = ui
            .handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
            .unwrap();
        assert!(cancel.is_none());
        assert!(ui.replying_to.is_none());
        assert!(!ui.quit_confirmation);

        let confirm = ui
            .handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
            .unwrap();
        assert!(confirm.is_none());
        assert!(ui.quit_confirmation);

        let quit = ui
            .handle_terminal_event(key(KeyCode::Char('y'), KeyModifiers::NONE))
            .unwrap();
        assert!(matches!(quit, Some(crate::commands::UiCommand::Quit)));
    }

    #[test]
    fn ctrl_c_quits_immediately() {
        let mut ui = chat_ui_with_messages();

        let quit = ui
            .handle_terminal_event(key(KeyCode::Char('c'), KeyModifiers::CONTROL))
            .unwrap();
        assert!(matches!(quit, Some(crate::commands::UiCommand::Quit)));
    }

    #[test]
    fn ctrl_c_quits_even_with_dialog_open() {
        for quit_dialog in [false, true] {
            let mut ui = chat_ui_with_messages();
            if quit_dialog {
                ui.handle_terminal_event(key(KeyCode::Esc, KeyModifiers::NONE))
                    .unwrap();
                assert!(ui.quit_confirmation);
            } else {
                ui.show_help_dialog();
                assert!(ui.help_dialog.is_some());
            }

            let quit = ui
                .handle_terminal_event(key(KeyCode::Char('c'), KeyModifiers::CONTROL))
                .unwrap();
            assert!(matches!(quit, Some(crate::commands::UiCommand::Quit)));
        }
    }

    /// The cursor's row in the last drawn frame, split into the text before the
    /// cursor and the text from the cursor onwards.
    fn row_split_at_cursor(terminal: &mut Terminal<TestBackend>) -> (String, String) {
        let cursor = terminal.get_cursor_position().unwrap();
        let buffer = terminal.backend().buffer();
        let width = buffer.area.width;
        let row = |columns: std::ops::Range<u16>| {
            columns
                .map(|x| buffer[(x, cursor.y)].symbol())
                .collect::<String>()
        };
        (row(0..cursor.x.min(width)), row(cursor.x.min(width)..width))
    }

    #[test]
    fn long_input_scrolls_to_keep_the_cursor_visible() {
        for in_add_contact_dialog in [false, true] {
            let mut ui = chat_ui_with_messages();
            if in_add_contact_dialog {
                ui.show_add_contact_dialog("example.com");
            }
            for c in format!("start{}end", "-".repeat(100)).chars() {
                ui.handle_terminal_event(key(KeyCode::Char(c), KeyModifiers::NONE))
                    .unwrap();
            }
            let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();

            terminal.draw(|frame| ui.draw(frame)).unwrap();
            let (before, after) = row_split_at_cursor(&mut terminal);
            assert!(before.ends_with("---end"), "{before:?}");
            assert!(!before.contains("start"), "{before:?}");
            assert!(after.starts_with(" │"), "{after:?}");

            ui.handle_terminal_event(key(KeyCode::Home, KeyModifiers::NONE))
                .unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            let (before, after) = row_split_at_cursor(&mut terminal);
            assert!(before.ends_with('│'), "{before:?}");
            assert!(after.starts_with("start---"), "{after:?}");
        }
    }

    #[test]
    fn input_cursor_is_measured_in_terminal_columns() {
        // Each emoji is one character but two terminal columns wide.
        let short = Input::new("😀😀".to_string());
        assert_eq!(
            input_scroll_and_cursor(&short, Rect::new(0, 0, 12, 3)),
            (0, Position::new(5, 1))
        );

        // 16 columns of text with room for 9: scrolling 7 columns would split
        // an emoji, so it scrolls 8 and the cursor follows the fourth visible emoji.
        let long = Input::new("😀".repeat(8));
        assert_eq!(
            input_scroll_and_cursor(&long, Rect::new(0, 0, 12, 3)),
            (8, Position::new(9, 1))
        );
    }

    #[test]
    fn help_dialog_scrolls_to_every_shortcut_in_a_short_terminal() {
        let screen = |ui: &ChatUI, width: u16, height: u16| {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
        };

        // Everything fits, so arrow keys close the dialog as before.
        let mut ui = chat_ui_with_messages();
        ui.show_help_dialog();
        let rendered = screen(&ui, 120, 40);
        for entry in ["Ctrl+S", "Ctrl+L", "Ctrl+N", "Press any key to close"] {
            assert!(rendered.contains(entry), "{entry} missing");
        }
        ui.handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
            .unwrap();
        assert!(ui.help_dialog.is_none());

        // A standard 80x24 terminal is too short, so the dialog scrolls instead.
        ui.show_help_dialog();
        let rendered = screen(&ui, 80, 24);
        assert!(rendered.contains("↑/↓ scroll"));
        assert!(!rendered.contains("Ctrl+N"));
        for _ in 0..30 {
            ui.handle_terminal_event(key(KeyCode::Down, KeyModifiers::NONE))
                .unwrap();
        }
        assert!(ui.help_dialog.is_some());
        let rendered = screen(&ui, 80, 24);
        assert!(rendered.contains("Ctrl+L"));
        assert!(rendered.contains("Ctrl+N"));

        ui.handle_terminal_event(key(KeyCode::Char('x'), KeyModifiers::NONE))
            .unwrap();
        assert!(ui.help_dialog.is_none());
        assert!(ui.input.value().is_empty());

        ui.show_help_dialog();
        for (width, height) in [(1, 1), (4, 4), (20, 6)] {
            screen(&ui, width, height);
        }
    }

    #[test]
    fn ctrl_l_toggles_system_message_visibility() {
        let rendered = |ui: &ChatUI| {
            let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            terminal
                .backend()
                .buffer()
                .content
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>()
        };
        let mut ui = chat_ui_with_messages();
        ui.add_message(Message::system("me", "A system message"));
        ui.input = Input::new("unsent draft".to_string());
        assert!(rendered(&ui).contains("A system message"));

        for hidden in [true, false] {
            let command = ui
                .handle_terminal_event(key(KeyCode::Char('l'), KeyModifiers::CONTROL))
                .unwrap();

            assert!(matches!(
                command,
                Some(crate::commands::UiCommand::ToggleSystemMessages)
            ));
            assert_eq!(ui.system_messages_hidden(), hidden);
            assert_eq!(ui.input.value(), "unsent draft");
            // The confirmation toast overlaps the message lines, so check it separately.
            assert_eq!(ui.toasts.len(), 1);
            ui.toasts.clear();
            let screen = rendered(&ui);
            assert_eq!(screen.contains("A system message"), !hidden);
            assert!(screen.contains("first message"));
            assert!(screen.contains("second message"));
        }
    }

    #[test]
    fn ctrl_p_toggles_message_carbons() {
        let mut ui = chat_ui_with_messages();

        let command = ui
            .handle_terminal_event(key(KeyCode::Char('p'), KeyModifiers::CONTROL))
            .unwrap();
        assert!(matches!(
            command,
            Some(crate::commands::UiCommand::ToggleCarbons)
        ));
    }

    #[test]
    fn carbons_state_is_shown_in_the_top_right_corner() {
        let top_row = |ui: &ChatUI, width: u16| {
            let mut terminal = Terminal::new(TestBackend::new(width, 20)).unwrap();
            terminal.draw(|frame| ui.draw(frame)).unwrap();
            let buffer = terminal.backend().buffer();
            (0..width).map(|x| buffer[(x, 0)].symbol()).collect::<String>()
        };
        let mut ui = chat_ui_with_messages();

        let row = top_row(&ui, 100);
        assert!(row.ends_with("Ctrl+P carbons [disabled]┐"), "{row:?}");

        ui.set_carbons_enabled(true);
        let row = top_row(&ui, 100);
        assert!(row.ends_with("Ctrl+P carbons [enabled]┐"), "{row:?}");

        // Too narrow to fit beside the panel title: hidden rather than overlapping it.
        let row = top_row(&ui, 40);
        assert!(
            row.contains("Messages") && !row.contains("carbons"),
            "{row:?}"
        );
    }
}
